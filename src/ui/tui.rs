use super::{context, options};
use crate::ScanArgs;
use freespace::clean::CleanOptions;
use freespace::model::{Confidence, Finding, Regen, Risk};
use freespace::platform::free_space;
use freespace::units::{human, human_opt};
use freespace::{scan, Check, Ctx, Preset, ScanProgress, Tree};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

const ACCENT: Color = Color::Rgb(122, 162, 247);
const DIM: Color = Color::Rgb(110, 115, 140);
const SEL_BG: Color = Color::Rgb(40, 44, 64);

enum Msg {
    Progress(ScanProgress),
    Done(Vec<Finding>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Row {
    Category(usize),
    Group(usize, usize),
    Item(usize, usize, usize, bool),
}

struct Scanning {
    rx: Receiver<Msg>,
    total: usize,
    done: usize,
    recent: Vec<String>,
    started: Instant,
}

struct Confirm {
    risky: Vec<usize>,
    approved: HashSet<usize>,
    pos: usize,
    input: String,
    error: Option<String>,
}

enum Mode {
    Scanning(Scanning),
    Browse,
    Confirm(Confirm),
    Help,
}

enum Exit {
    Quit,
    Clean(Vec<Finding>, bool),
}

struct App {
    ctx: Arc<Ctx>,
    args: ScanArgs,
    mode: Mode,
    tree: Tree,
    open_categories: HashSet<usize>,
    open_groups: HashSet<(usize, usize)>,
    rows: Vec<Row>,
    list: ListState,
    preset: usize,
    trash_risky: bool,
    flash: Option<(String, Instant)>,
    free: Option<u64>,
    scan_time: Duration,
}

pub fn run(args: &ScanArgs) -> anyhow::Result<()> {
    let ctx = Arc::new(context(args));
    let mut preset = 0;
    let mut trash = true;
    loop {
        let mut terminal = ratatui::init();
        let result = App::new(ctx.clone(), args, preset, trash).run(&mut terminal);
        ratatui::restore();
        match result? {
            (Exit::Quit, _, _) => return Ok(()),
            (Exit::Clean(findings, trash_risky), p, _) => {
                preset = p;
                trash = trash_risky;
                let refs: Vec<&Finding> = findings.iter().collect();
                let opts = CleanOptions { trash_risky, skip_in_use: true };
                super::cli::execute_and_report(&ctx, &refs, &opts);
                print!("\nPress Enter to rescan and go back, or q + Enter to quit: ");
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().lock().read_line(&mut line)?;
                if line.trim().eq_ignore_ascii_case("q") {
                    return Ok(());
                }
            }
        }
    }
}

fn start_scan(ctx: Arc<Ctx>, args: &ScanArgs) -> Scanning {
    let (tx, rx) = mpsc::channel();
    let opts = options(args, Vec::new());
    thread::spawn(move || {
        let progress_tx = tx.clone();
        let progress = move |p: ScanProgress| {
            let _ = progress_tx.send(Msg::Progress(p));
        };
        let findings = scan(&ctx, &opts, &progress);
        let _ = tx.send(Msg::Done(findings));
    });
    Scanning { rx, total: 0, done: 0, recent: Vec::new(), started: Instant::now() }
}

impl App {
    fn new(ctx: Arc<Ctx>, args: &ScanArgs, preset: usize, trash_risky: bool) -> App {
        let scanning = start_scan(ctx.clone(), args);
        App {
            args: args.clone(),
            free: free_space(&ctx.home),
            ctx,
            mode: Mode::Scanning(scanning),
            tree: Tree::default(),
            open_categories: HashSet::new(),
            open_groups: HashSet::new(),
            rows: Vec::new(),
            list: ListState::default(),
            preset,
            trash_risky,
            flash: None,
            scan_time: Duration::ZERO,
        }
    }

    fn run(mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<(Exit, usize, bool)> {
        loop {
            if let Mode::Scanning(s) = &mut self.mode {
                let mut finished = None;
                while let Ok(msg) = s.rx.try_recv() {
                    match msg {
                        Msg::Progress(ScanProgress::Started { total }) => s.total = total,
                        Msg::Progress(ScanProgress::Finished { label, found }) => {
                            s.done += 1;
                            s.recent.push(if found > 0 { format!("{label}  ({found})") } else { label });
                            if s.recent.len() > 200 {
                                s.recent.remove(0);
                            }
                        }
                        Msg::Done(f) => finished = Some((f, s.started.elapsed())),
                    }
                }
                if let Some((findings, elapsed)) = finished {
                    self.scan_time = elapsed;
                    self.load(findings);
                }
            }
            terminal.draw(|f| self.draw(f))?;
            if !event::poll(Duration::from_millis(80))? {
                continue;
            }
            let Event::Key(key) = event::read()? else { continue };
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                return Ok((Exit::Quit, self.preset, self.trash_risky));
            }
            if let Some(exit) = self.handle(key) {
                return Ok((exit, self.preset, self.trash_risky));
            }
        }
    }

    fn load(&mut self, findings: Vec<Finding>) {
        self.tree = Tree::new(findings);
        self.tree.apply_preset(Preset::ALL[self.preset]);
        self.open_categories = (0..self.tree.categories.len()).collect();
        self.mode = Mode::Browse;
        self.rebuild_rows();
        self.list.select(if self.rows.is_empty() { None } else { Some(0) });
    }

    fn rebuild_rows(&mut self) {
        let mut rows = Vec::new();
        for (ci, cat) in self.tree.categories.iter().enumerate() {
            rows.push(Row::Category(ci));
            if !self.open_categories.contains(&ci) {
                continue;
            }
            for (gi, g) in cat.groups.iter().enumerate() {
                if g.items.len() == 1 {
                    rows.push(Row::Item(ci, gi, g.items[0], true));
                    continue;
                }
                rows.push(Row::Group(ci, gi));
                if self.open_groups.contains(&(ci, gi)) {
                    rows.extend(g.items.iter().map(|i| Row::Item(ci, gi, *i, false)));
                }
            }
        }
        self.rows = rows;
        if let Some(sel) = self.list.selected() {
            if sel >= self.rows.len() {
                self.list.select(self.rows.len().checked_sub(1));
            }
        }
    }

    fn current(&self) -> Option<Row> {
        self.list.selected().and_then(|i| self.rows.get(i).copied())
    }

    fn items_of(&self, row: Row) -> Vec<usize> {
        match row {
            Row::Category(ci) => self.tree.categories[ci].items(),
            Row::Group(ci, gi) => self.tree.categories[ci].groups[gi].items.clone(),
            Row::Item(_, _, i, _) => vec![i],
        }
    }

    fn say(&mut self, msg: impl Into<String>) {
        self.flash = Some((msg.into(), Instant::now()));
    }

    fn move_by(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        let cur = self.list.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, self.rows.len() as isize - 1);
        self.list.select(Some(next as usize));
    }

    fn select_row(&mut self, target: Row) {
        if let Some(pos) = self.rows.iter().position(|r| *r == target) {
            self.list.select(Some(pos));
        }
    }

    fn expand(&mut self, open: bool) {
        let Some(row) = self.current() else { return };
        match row {
            Row::Category(ci) => {
                if open {
                    self.open_categories.insert(ci);
                } else {
                    self.open_categories.remove(&ci);
                }
            }
            Row::Group(ci, gi) => {
                if open {
                    self.open_groups.insert((ci, gi));
                } else if !self.open_groups.remove(&(ci, gi)) {
                    self.open_categories.remove(&ci);
                    self.rebuild_rows();
                    self.select_row(Row::Category(ci));
                    return;
                }
            }
            Row::Item(ci, gi, _, flat) => {
                if !open {
                    if flat {
                        self.open_categories.remove(&ci);
                        self.rebuild_rows();
                        self.select_row(Row::Category(ci));
                    } else {
                        self.open_groups.remove(&(ci, gi));
                        self.rebuild_rows();
                        self.select_row(Row::Group(ci, gi));
                    }
                    return;
                }
            }
        }
        self.rebuild_rows();
    }

    fn toggle_open(&mut self) {
        match self.current() {
            Some(Row::Category(ci)) => self.expand(!self.open_categories.contains(&ci)),
            Some(Row::Group(ci, gi)) => self.expand(!self.open_groups.contains(&(ci, gi))),
            _ => {}
        }
    }

    fn handle(&mut self, key: KeyEvent) -> Option<Exit> {
        if let (true, KeyCode::Char(c)) = (key.modifiers.contains(KeyModifiers::ALT), key.code) {
            if let Some(exit) = self.handle(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)) {
                return Some(exit);
            }
            return self.handle(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        match &mut self.mode {
            Mode::Scanning(_) => {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    return Some(Exit::Quit);
                }
                None
            }
            Mode::Help => {
                self.mode = Mode::Browse;
                None
            }
            Mode::Confirm(_) => self.handle_confirm(key),
            Mode::Browse => self.handle_browse(key),
        }
    }

    fn handle_browse(&mut self, key: KeyEvent) -> Option<Exit> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Some(Exit::Quit),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-15),
            KeyCode::PageDown => self.move_by(15),
            KeyCode::Home | KeyCode::Char('g') => self.list.select(Some(0)),
            KeyCode::End | KeyCode::Char('G') => self.list.select(self.rows.len().checked_sub(1)),
            KeyCode::Right | KeyCode::Char('l') => self.expand(true),
            KeyCode::Left | KeyCode::Char('h') => self.expand(false),
            KeyCode::Enter => self.toggle_open(),
            KeyCode::Char(' ') => {
                if let Some(row) = self.current() {
                    let items = self.items_of(row);
                    self.tree.toggle(&items);
                    if matches!(row, Row::Item(..)) {
                        self.move_by(1);
                    }
                }
            }
            KeyCode::Char('a') => {
                self.tree.set_all(true);
                self.say("Selected everything. Risky items will still ask for typed confirmation.");
            }
            KeyCode::Char('n') => self.tree.set_all(false),
            KeyCode::Char('p') => {
                self.preset = (self.preset + 1) % Preset::ALL.len();
                let p = Preset::ALL[self.preset];
                self.tree.apply_preset(p);
                self.say(format!("Preset {}: {}", p.label(), p.describe()));
            }
            KeyCode::Char('d') => {
                let n = self.tree.deselect_downloads();
                self.say(format!("Deselected {n} items that would need to be downloaded again"));
            }
            KeyCode::Char('t') => {
                self.trash_risky = !self.trash_risky;
                self.say(if self.trash_risky {
                    "Risky items will be moved to the trash"
                } else {
                    "Risky items will be deleted permanently"
                });
            }
            KeyCode::Char('e') => {
                let open = self.open_groups.len() < self.tree.categories.iter().map(|c| c.groups.len()).sum::<usize>();
                self.open_categories = (0..self.tree.categories.len()).collect();
                self.open_groups = if open {
                    self.tree.categories.iter().enumerate().flat_map(|(ci, c)| (0..c.groups.len()).map(move |gi| (ci, gi))).collect()
                } else {
                    HashSet::new()
                };
                self.rebuild_rows();
            }
            KeyCode::Char('r') => {
                self.mode = Mode::Scanning(start_scan(self.ctx.clone(), &self.args));
            }
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('c') | KeyCode::Delete => {
                if self.tree.selected_findings().is_empty() {
                    self.say("Nothing selected. Use SPACE to mark items.");
                } else {
                    let risky = (0..self.tree.findings.len())
                        .filter(|i| self.tree.selected[*i] && self.tree.findings[*i].risk == Risk::Risky)
                        .collect();
                    self.mode = Mode::Confirm(Confirm { risky, approved: HashSet::new(), pos: 0, input: String::new(), error: None });
                }
            }
            _ => {}
        }
        None
    }

    fn handle_confirm(&mut self, key: KeyEvent) -> Option<Exit> {
        let Mode::Confirm(c) = &mut self.mode else { return None };
        if key.code == KeyCode::Esc {
            self.mode = Mode::Browse;
            return None;
        }
        if c.pos < c.risky.len() {
            let f = &self.tree.findings[c.risky[c.pos]];
            match key.code {
                KeyCode::Enter => {
                    if c.input == f.confirm_token {
                        c.approved.insert(c.risky[c.pos]);
                        c.pos += 1;
                        c.input.clear();
                        c.error = None;
                    } else {
                        c.error = Some("That doesn't match. Type it exactly, or press Tab to skip this item.".into());
                    }
                }
                KeyCode::Tab => {
                    c.pos += 1;
                    c.input.clear();
                    c.error = None;
                }
                KeyCode::Backspace => {
                    c.input.pop();
                }
                KeyCode::Char(ch) => c.input.push(ch),
                _ => {}
            }
            return None;
        }
        match key.code {
            KeyCode::Enter | KeyCode::Char('y') => {
                let plan: Vec<Finding> = self
                    .tree
                    .findings
                    .iter()
                    .enumerate()
                    .filter(|(i, f)| self.tree.selected[*i] && (f.risk != Risk::Risky || c.approved.contains(i)))
                    .map(|(_, f)| f.clone())
                    .collect();
                if plan.is_empty() {
                    self.mode = Mode::Browse;
                    self.say("Nothing left to clean after skipping risky items.");
                    return None;
                }
                Some(Exit::Clean(plan, self.trash_risky))
            }
            KeyCode::Char('n') => {
                self.mode = Mode::Browse;
                None
            }
            _ => None,
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(5), Constraint::Length(2)])
            .split(area);
        self.draw_header(frame, chunks[0]);
        match &self.mode {
            Mode::Scanning(s) => draw_scanning(frame, chunks[1], s),
            _ => {
                let body = if area.width >= 110 {
                    Layout::default()
                        .direction(Direction::Horizontal)
                        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
                        .split(chunks[1])
                } else {
                    Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([Constraint::Min(6), Constraint::Length(chunks[1].height / 3)])
                        .split(chunks[1])
                };
                self.draw_tree(frame, body[0]);
                self.draw_details(frame, body[1]);
            }
        }
        self.draw_footer(frame, chunks[2]);
        match &self.mode {
            Mode::Confirm(c) => self.draw_confirm(frame, area, c),
            Mode::Help => draw_help(frame, area),
            _ => {}
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let mut spans = vec![
            Span::styled(" freespace ", Style::new().bg(ACCENT).fg(Color::Black).bold()),
            Span::raw("  "),
            Span::styled(format!("free: {}", human_opt(self.free)), Style::new().fg(Color::White)),
        ];
        if !matches!(self.mode, Mode::Scanning(_)) {
            spans.push(Span::styled("  ·  ", Style::new().fg(DIM)));
            spans.push(Span::styled(
                format!("found {} in {} items", human(self.tree.total_bytes()), self.tree.findings.len()),
                Style::new().fg(Color::White),
            ));
            spans.push(Span::styled(format!(" ({:.1}s)", self.scan_time.as_secs_f32()), Style::new().fg(DIM)));
            spans.push(Span::styled("  ·  preset: ", Style::new().fg(DIM)));
            spans.push(Span::styled(Preset::ALL[self.preset].label(), Style::new().fg(ACCENT).bold()));
            if !self.trash_risky {
                spans.push(Span::styled("  ·  risky: permanent", Style::new().fg(Color::Red)));
            }
        }
        if self.ctx.is_admin {
            spans.push(Span::styled("  ·  running as admin", Style::new().fg(Color::Blue)));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        let key = |k: &'static str| Span::styled(k, Style::new().fg(ACCENT).bold());
        let txt = |t: &'static str| Span::styled(t, Style::new().fg(DIM));
        let hints = match self.mode {
            Mode::Scanning(_) => Line::from(vec![key(" q"), txt(" quit")]),
            Mode::Confirm(_) => {
                Line::from(vec![key(" Enter"), txt(" confirm  "), key("Tab"), txt(" skip risky item  "), key("Esc"), txt(" back")])
            }
            _ => Line::from(vec![
                key(" ↑↓"),
                txt(" move  "),
                key("←→"),
                txt(" fold  "),
                key("SPACE"),
                txt(" mark  "),
                key("p"),
                txt(" preset  "),
                key("a/n"),
                txt(" all/none  "),
                key("d"),
                txt(" no re-downloads  "),
                key("c"),
                txt(" clean  "),
                key("r"),
                txt(" rescan  "),
                key("?"),
                txt(" help  "),
                key("q"),
                txt(" quit"),
            ]),
        };
        let selected = self.tree.selected_findings();
        let status = if let Some((msg, at)) = self.flash.as_ref().filter(|(_, at)| at.elapsed() < Duration::from_secs(5)) {
            let _ = at;
            Line::from(Span::styled(format!(" {msg}"), Style::new().fg(Color::Yellow)))
        } else if matches!(self.mode, Mode::Scanning(_)) {
            Line::from(Span::styled(" Scanning is read-only: nothing is modified until you confirm a cleanup.", Style::new().fg(DIM)))
        } else {
            let risky = selected.iter().filter(|f| f.risk == Risk::Risky).count();
            let busy = selected.iter().filter(|f| f.in_use).count();
            let mut spans = vec![
                Span::styled(format!(" {} selected", selected.len()), Style::new().fg(Color::White).bold()),
                Span::raw(" · "),
                Span::styled(human(self.tree.selected_bytes()), Style::new().fg(Color::Green).bold()),
            ];
            if risky > 0 {
                spans.push(Span::styled(format!(" · {risky} risky"), Style::new().fg(Color::Red)));
            }
            if busy > 0 {
                spans.push(Span::styled(format!(" · {busy} in use (will be skipped)"), Style::new().fg(Color::Magenta)));
            }
            Line::from(spans)
        };
        frame.render_widget(Paragraph::new(vec![status, hints]), area);
    }

    fn draw_tree(&mut self, frame: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(DIM))
            .title(Span::styled(" Results ", Style::new().fg(ACCENT).bold()));
        let inner_width = area.width.saturating_sub(4) as usize;
        if self.rows.is_empty() {
            let p = Paragraph::new("\n  Nothing to clean. Your disk is already tidy.").block(block).style(Style::new().fg(DIM));
            frame.render_widget(p, area);
            return;
        }
        let items: Vec<ListItem> = self.rows.iter().map(|r| ListItem::new(self.row_line(*r, inner_width))).collect();
        let list = List::new(items).block(block).highlight_style(Style::new().bg(SEL_BG).add_modifier(Modifier::BOLD));
        frame.render_stateful_widget(list, area, &mut self.list);
    }

    fn checkbox(&self, items: &[usize]) -> Span<'static> {
        match self.tree.check(items) {
            Check::All => Span::styled("[x] ", Style::new().fg(Color::Green).bold()),
            Check::Partial => Span::styled("[-] ", Style::new().fg(Color::Yellow).bold()),
            Check::None => Span::styled("[ ] ", Style::new().fg(DIM)),
        }
    }

    fn row_line(&self, row: Row, width: usize) -> Line<'static> {
        match row {
            Row::Category(ci) => {
                let c = &self.tree.categories[ci];
                let items = c.items();
                let arrow = if self.open_categories.contains(&ci) { "▾ " } else { "▸ " };
                let size = size_label(self.tree.selected_bytes_in(&items), c.bytes);
                let name = fit(c.category.label(), width.saturating_sub(6 + size.width()));
                Line::from(vec![
                    Span::styled(arrow, Style::new().fg(ACCENT)),
                    self.checkbox(&items),
                    Span::styled(name, Style::new().fg(Color::White).bold()),
                    Span::styled(size, Style::new().fg(Color::White).bold()),
                ])
            }
            Row::Group(ci, gi) => {
                let g = &self.tree.categories[ci].groups[gi];
                let arrow = if self.open_groups.contains(&(ci, gi)) { "▾ " } else { "▸ " };
                let size = size_label(self.tree.selected_bytes_in(&g.items), g.bytes);
                let label = format!("{} ({})", g.name, g.items.len());
                let name = fit(&label, width.saturating_sub(8 + size.width()));
                Line::from(vec![
                    Span::raw("  "),
                    Span::styled(arrow, Style::new().fg(ACCENT)),
                    self.checkbox(&g.items),
                    Span::styled(name, Style::new().fg(ACCENT)),
                    Span::styled(size, Style::new().fg(ACCENT)),
                ])
            }
            Row::Item(ci, gi, i, flat) => {
                let f = &self.tree.findings[i];
                let indent = if flat { "    " } else { "      " };
                let label = if flat { format!("{} · {}", self.tree.categories[ci].groups[gi].name, f.title) } else { f.title.clone() };
                let tail_width = 10 + 1 + 9 + 3;
                let name = fit(&label, width.saturating_sub(indent.len() + 4 + tail_width));
                let mut flags = String::new();
                flags.push(if f.in_use { '●' } else { ' ' });
                flags.push(if f.requires_admin { '#' } else { ' ' });
                flags.push(if f.regen == Regen::Download { '⇣' } else { ' ' });
                let name_style = if flat { Style::new().fg(Color::White) } else { Style::new().fg(Color::Gray) };
                Line::from(vec![
                    Span::raw(indent),
                    self.checkbox(&[i]),
                    Span::styled(name, name_style),
                    Span::styled(format!("{:>10} ", human_opt(f.bytes)), Style::new().fg(Color::White)),
                    Span::styled(format!("{:<9}", f.risk.label()), risk_style(f.risk)),
                    Span::styled(flags, Style::new().fg(Color::Magenta)),
                ])
            }
        }
    }

    fn draw_details(&self, frame: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(DIM))
            .title(Span::styled(" Details ", Style::new().fg(ACCENT).bold()));
        let lines = match self.current() {
            Some(Row::Item(_, _, i, _)) => finding_lines(&self.tree.findings[i], self.trash_risky),
            Some(row) => {
                let items = self.items_of(row);
                let title = match row {
                    Row::Category(ci) => self.tree.categories[ci].category.label().to_string(),
                    Row::Group(ci, gi) => self.tree.categories[ci].groups[gi].name.clone(),
                    _ => String::new(),
                };
                let count = |r: Risk| items.iter().filter(|i| self.tree.findings[**i].risk == r).count();
                let total: u64 = items.iter().map(|i| self.tree.findings[*i].size_or_zero()).sum();
                vec![
                    Line::from(Span::styled(title, Style::new().fg(Color::White).bold())),
                    Line::raw(""),
                    kv("Items", items.len().to_string()),
                    kv("Total", human(total)),
                    kv("Selected", human(self.tree.selected_bytes_in(&items))),
                    Line::raw(""),
                    Line::from(vec![
                        Span::styled(format!("{} safe  ", count(Risk::Safe)), risk_style(Risk::Safe)),
                        Span::styled(format!("{} moderate  ", count(Risk::Moderate)), risk_style(Risk::Moderate)),
                        Span::styled(format!("{} risky", count(Risk::Risky)), risk_style(Risk::Risky)),
                    ]),
                    Line::raw(""),
                    Line::from(Span::styled("SPACE marks or unmarks everything inside.", Style::new().fg(DIM))),
                ]
            }
            None => Vec::new(),
        };
        frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), area);
    }

    fn draw_confirm(&self, frame: &mut Frame, area: Rect, c: &Confirm) {
        let popup = centered(area, 76, 70);
        frame.render_widget(Clear, popup);
        let mut selected = self.tree.selected_findings();
        selected.sort_by_key(|f| (std::cmp::Reverse(f.risk), std::cmp::Reverse(f.size_or_zero())));
        let mut lines = vec![
            Line::from(Span::styled(
                format!("Clean {} items · {}", selected.len(), human(self.tree.selected_bytes())),
                Style::new().fg(Color::White).bold(),
            )),
            Line::raw(""),
        ];
        let max = popup.height.saturating_sub(12) as usize;
        for f in selected.iter().take(max) {
            let marker = if f.in_use { Span::styled(" (in use, skipped)", Style::new().fg(Color::Magenta)) } else { Span::raw("") };
            lines.push(Line::from(vec![
                Span::styled(format!("  {:<9}", f.risk.label()), risk_style(f.risk)),
                Span::styled(format!("{:>10}  ", human_opt(f.bytes)), Style::new().fg(Color::White)),
                Span::raw(fit(&f.title, popup.width.saturating_sub(30) as usize)),
                marker,
            ]));
        }
        if selected.len() > max {
            lines.push(Line::from(Span::styled(format!("  ... and {} more", selected.len() - max), Style::new().fg(DIM))));
        }
        lines.push(Line::raw(""));
        if selected.iter().any(|f| f.requires_admin) {
            lines.push(Line::from(Span::styled(
                "Some steps need administrator rights (sudo will ask for your password).",
                Style::new().fg(Color::Blue),
            )));
        }
        if c.pos < c.risky.len() {
            let f = &self.tree.findings[c.risky[c.pos]];
            lines.push(Line::from(Span::styled(
                format!("Risky item {}/{}: {}", c.pos + 1, c.risky.len(), f.title),
                Style::new().fg(Color::Red).bold(),
            )));
            if !f.reason.is_empty() {
                lines.push(Line::from(Span::styled(f.reason.clone(), Style::new().fg(DIM))));
            }
            lines.push(Line::from(vec![
                Span::raw("Type "),
                Span::styled(f.confirm_token.clone(), Style::new().fg(Color::Yellow).bold()),
                Span::raw(" to confirm, Tab to skip:"),
            ]));
            lines.push(Line::from(vec![
                Span::styled("> ", Style::new().fg(ACCENT)),
                Span::styled(c.input.clone(), Style::new().fg(Color::White).bold()),
                Span::styled("█", Style::new().fg(ACCENT)),
            ]));
            if let Some(e) = &c.error {
                lines.push(Line::from(Span::styled(e.clone(), Style::new().fg(Color::Red))));
            }
        } else {
            if !c.risky.is_empty() {
                let skipped = c.risky.len() - c.approved.len();
                let where_to = if self.trash_risky { "moved to the trash" } else { "deleted permanently" };
                lines.push(Line::from(Span::styled(
                    format!("{} risky approved ({where_to}), {skipped} skipped.", c.approved.len()),
                    Style::new().fg(Color::Yellow),
                )));
            }
            lines.push(Line::from(vec![
                Span::styled("Press ", Style::new().fg(Color::White)),
                Span::styled("Enter", Style::new().fg(Color::Green).bold()),
                Span::styled(" to start cleaning, ", Style::new().fg(Color::White)),
                Span::styled("Esc", Style::new().fg(ACCENT).bold()),
                Span::styled(" to go back.", Style::new().fg(Color::White)),
            ]));
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Double)
            .border_style(Style::new().fg(Color::Yellow))
            .title(Span::styled(" Confirm cleanup ", Style::new().fg(Color::Yellow).bold()));
        frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), popup);
    }
}

fn draw_scanning(frame: &mut Frame, area: Rect, s: &Scanning) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(DIM))
        .title(Span::styled(" Scanning ", Style::new().fg(ACCENT).bold()));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1), Constraint::Length(1), Constraint::Min(1)])
        .split(inner);
    let ratio = if s.total == 0 { 0.0 } else { s.done as f64 / s.total as f64 };
    let gauge = Gauge::default().gauge_style(Style::new().fg(ACCENT).bg(SEL_BG)).ratio(ratio.min(1.0)).label(format!(
        "{}/{} detectors · {:.1}s",
        s.done,
        s.total,
        s.started.elapsed().as_secs_f32()
    ));
    frame.render_widget(gauge, parts[1]);
    let n = parts[3].height as usize;
    let lines: Vec<Line> = s
        .recent
        .iter()
        .rev()
        .take(n)
        .map(|l| Line::from(vec![Span::styled("  ✓ ", Style::new().fg(Color::Green)), Span::styled(l.clone(), Style::new().fg(DIM))]))
        .collect();
    frame.render_widget(Paragraph::new(lines), parts[3]);
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let popup = centered(area, 70, 80);
    frame.render_widget(Clear, popup);
    let k = |key: &'static str, what: &'static str| {
        Line::from(vec![Span::styled(format!("  {key:<12}"), Style::new().fg(ACCENT).bold()), Span::raw(what)])
    };
    let mut lines = vec![
        k("↑ ↓ j k", "Move"),
        k("→ l / ← h", "Expand / collapse"),
        k("Enter", "Expand or collapse a category or group"),
        k("e", "Expand or collapse every group"),
        k("SPACE", "Mark / unmark (whole category or group at once)"),
        k("a / n", "Mark everything / nothing"),
        k("p", "Cycle presets: Quick, Developer, Gamer, Deep, Nuke Docker"),
        k("d", "Unmark items that would need to be downloaded again"),
        k("t", "Toggle trash vs permanent delete for risky items"),
        k("c / Del", "Review the plan and clean"),
        k("r", "Rescan"),
        k("q / Esc", "Quit"),
        Line::raw(""),
        Line::from(Span::styled("  Columns", Style::new().fg(Color::White).bold())),
        Line::from(vec![
            Span::styled("  ●", Style::new().fg(Color::Magenta)),
            Span::raw(" in use by a running app (skipped while it runs)"),
        ]),
        Line::from(vec![Span::styled("  #", Style::new().fg(Color::Magenta)), Span::raw(" needs administrator rights")]),
        Line::from(vec![Span::styled("  ⇣", Style::new().fg(Color::Magenta)), Span::raw(" downloaded again when needed (bandwidth)")]),
        Line::raw(""),
        Line::from(vec![Span::styled("  Safe", risk_style(Risk::Safe)), Span::raw("     regenerates by itself, no user data")]),
        Line::from(vec![Span::styled("  Moderate", risk_style(Risk::Moderate)), Span::raw(" costs time/bandwidth or minor state")]),
        Line::from(vec![Span::styled("  Risky", risk_style(Risk::Risky)), Span::raw("    may hold your data, needs typed confirmation")]),
    ];
    lines.insert(0, Line::raw(""));
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT))
        .title(Span::styled(" Help · any key to close ", Style::new().fg(ACCENT).bold()));
    frame.render_widget(Paragraph::new(lines).block(block), popup);
}

fn finding_lines(f: &Finding, trash: bool) -> Vec<Line<'static>> {
    let conf_style = match f.confidence {
        Confidence::High => Style::new().fg(Color::Green),
        Confidence::Medium => Style::new().fg(Color::Yellow),
        Confidence::Low => Style::new().fg(Color::Red),
    };
    let mut lines = vec![
        Line::from(Span::styled(f.title.clone(), Style::new().fg(Color::White).bold())),
        Line::from(Span::styled(f.id.clone(), Style::new().fg(DIM))),
        Line::raw(""),
        kv(
            "Size",
            format!(
                "{}{}",
                human_opt(f.bytes),
                f.apparent
                    .filter(|a| f.bytes.map(|b| a.abs_diff(b) > b / 10).unwrap_or(false))
                    .map(|a| format!(" (apparent {})", human(a)))
                    .unwrap_or_default()
            ),
        ),
        Line::from(vec![Span::styled("Risk        ", Style::new().fg(DIM)), Span::styled(f.risk.label(), risk_style(f.risk))]),
        Line::from(vec![
            Span::styled("Unused      ", Style::new().fg(DIM)),
            Span::styled(format!("{} confidence", f.confidence.label()), conf_style),
        ]),
        kv("Regenerate", f.regen.label().to_string()),
    ];
    if !f.reason.is_empty() {
        lines.push(kv("Why", f.reason.clone()));
    }
    if f.in_use {
        lines.push(Line::from(Span::styled(
            format!("● In use by {}: close it to clean", f.in_use_by.join(", ")),
            Style::new().fg(Color::Magenta),
        )));
    }
    if f.requires_admin {
        lines.push(Line::from(Span::styled("# Needs administrator rights", Style::new().fg(Color::Blue))));
    }
    if f.risk == Risk::Risky {
        let t = if trash && f.reversible() { "Goes to the trash (press t to change)" } else { "Deleted permanently" };
        lines.push(Line::from(Span::styled(t, Style::new().fg(Color::Red))));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(f.risk.describe(), Style::new().fg(DIM))));
    if !f.notes.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(f.notes.clone(), Style::new().fg(Color::Yellow))));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled("Will run", Style::new().fg(Color::White).bold())));
    for s in &f.steps {
        lines.push(Line::from(vec![Span::styled("→ ", Style::new().fg(ACCENT)), Span::raw(s.describe())]));
    }
    if !f.paths.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(format!("Paths ({})", f.paths.len()), Style::new().fg(Color::White).bold())));
        for p in f.paths.iter().take(12) {
            lines.push(Line::from(Span::styled(p.display().to_string(), Style::new().fg(DIM))));
        }
        if f.paths.len() > 12 {
            lines.push(Line::from(Span::styled(format!("... {} more", f.paths.len() - 12), Style::new().fg(DIM))));
        }
    }
    lines
}

fn kv(k: &str, v: String) -> Line<'static> {
    Line::from(vec![Span::styled(format!("{k:<12}"), Style::new().fg(DIM)), Span::styled(v, Style::new().fg(Color::White))])
}

fn risk_style(r: Risk) -> Style {
    match r {
        Risk::Safe => Style::new().fg(Color::Green),
        Risk::Moderate => Style::new().fg(Color::Yellow),
        Risk::Risky => Style::new().fg(Color::Red).bold(),
    }
}

fn size_label(selected: u64, total: u64) -> String {
    if selected == 0 || selected == total {
        format!("{:>10}", human(total))
    } else {
        format!("{} / {}", human(selected), human(total))
    }
}

fn fit(s: &str, width: usize) -> String {
    let w = s.width();
    if w <= width {
        return format!("{s}{}", " ".repeat(width - w));
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in s.chars() {
        let cw = ch.width().unwrap_or(0);
        if used + cw + 1 > width {
            break;
        }
        out.push(ch);
        used += cw;
    }
    out.push('…');
    used += 1;
    out.push_str(&" ".repeat(width.saturating_sub(used)));
    out
}

fn centered(area: Rect, pct_x: u16, pct_y: u16) -> Rect {
    let w = area.width * pct_x / 100;
    let h = area.height * pct_y / 100;
    Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h }
}
