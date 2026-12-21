//! Height-bounded terminal model for replaying selector frames.
//!
//! Tracks a fixed-height screen with bottom-truncation on resize, cursor-up
//! clamping, erase-line, erase-below, and bottom scrolling on newline.

pub(crate) struct BoundedScreen {
    rows: Vec<Vec<char>>,
    cols: usize,
    height: usize,
    row: usize,
    col: usize,
}

impl BoundedScreen {
    pub(crate) fn new(height: usize, cols: usize) -> Self {
        assert!(height >= 1 && cols >= 1);
        Self {
            rows: vec![vec![' '; cols]; height],
            cols,
            height,
            row: 0,
            col: 0,
        }
    }

    pub(crate) fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn resize(&mut self, height: usize, cols: usize) {
        assert!(height >= 1 && cols >= 1);
        if cols != self.cols {
            for row in &mut self.rows {
                row.resize(cols, ' ');
            }
            self.cols = cols;
            self.col = self.col.min(cols - 1);
        }
        if height < self.height {
            self.rows.truncate(height);
            self.row = self.row.min(height - 1);
        } else {
            while self.rows.len() < height {
                self.rows.push(vec![' '; cols]);
            }
        }
        self.height = height;
    }

    fn next_line(&mut self) {
        self.col = 0;
        if self.row + 1 < self.height {
            self.row += 1;
        } else {
            self.rows.remove(0);
            self.rows.push(vec![' '; self.cols]);
            self.row = self.height - 1;
        }
    }

    pub(crate) fn feed(&mut self, output: &str) {
        let chars: Vec<char> = output.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '\u{1b}' {
                assert_eq!(chars.get(i + 1), Some(&'['), "unexpected escape at {i}");
                let mut j = i + 2;
                while j < chars.len() && !chars[j].is_ascii_alphabetic() {
                    j += 1;
                }
                let params: String = chars[i + 2..j].iter().collect();
                match (params.as_str(), chars[j]) {
                    ("2", 'K') => self.rows[self.row].fill(' '),
                    ("", 'J') => {
                        for row in &mut self.rows[self.row..] {
                            row.fill(' ');
                        }
                    }
                    ("?2004", 'h') | ("?2004", 'l') => {}
                    (digits, 'A') => {
                        let count = digits.parse::<usize>().expect("cursor-up count");
                        self.row = self.row.saturating_sub(count);
                    }
                    _ => panic!("unexpected CSI {params:?}{}", chars[j]),
                }
                i = j + 1;
                continue;
            }
            match c {
                '\r' => self.col = 0,
                '\n' => self.next_line(),
                control if control.is_control() => panic!("unexpected control {control:?}"),
                printable => {
                    if self.col >= self.cols {
                        self.next_line();
                    }
                    self.rows[self.row][self.col] = printable;
                    self.col += 1;
                }
            }
            i += 1;
        }
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.rows
            .iter()
            .map(|row| row.iter().collect::<String>().trim_end().to_owned())
            .filter(|line| !line.is_empty())
            .collect()
    }
}
