//! A tiny demo target for FuzzLing.
//!
//! Reads `<a> <op> <b>` from stdin and evaluates it with checked arithmetic.
//! It panics on division by zero or overflow — exactly the inputs the grammar
//! is designed to help FuzzLing reach.
//!
//! Build with:  cargo build --example demo_target

fn main() {
    let mut s = String::new();
    if std::io::stdin().read_line(&mut s).is_err() {
        return;
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 3 {
        return;
    }
    let a: i64 = parts[0].parse().unwrap_or(0);
    let b: i64 = parts[2].parse().unwrap_or(0);
    let result = match parts[1] {
        "+" => a.checked_add(b),
        "-" => a.checked_sub(b),
        "*" => a.checked_mul(b),
        "/" => a.checked_div(b),
        _ => None,
    };
    match result {
        Some(v) => println!("{v}"),
        None => panic!(
            "arithmetic failure: {} {} {}",
            parts[0], parts[1], parts[2]
        ),
    }
}
