pub const WIDTH: usize = 3;
pub const DIGITS: usize = 2;
pub const NAMED_WIDTH: usize = 4;

fn padded(v: usize) -> String {
    format!("{:WIDTH$} {:.DIGITS$} {v:NAMED_WIDTH$}", 1, 1.0)
}
