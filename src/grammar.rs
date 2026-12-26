//! A tiny context-free grammar for structured input generation.
//!
//! Grammars are JSON objects mapping a `<symbol>` to a list of production
//! strings. Productions may reference other symbols with `<name>`. Expansion is
//! random and depth-limited to keep recursion bounded.

use std::collections::HashMap;

use rand::Rng;

#[derive(Clone)]
pub struct Grammar {
    pub rules: HashMap<String, Vec<String>>,
}

impl Grammar {
    pub fn from_json(s: &str) -> Result<Grammar, String> {
        let v: serde_json::Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
        let obj = v
            .as_object()
            .ok_or("grammar must be a JSON object of <symbol> -> [productions]")?;
        let mut rules = HashMap::new();
        for (k, val) in obj {
            let arr = val.as_array().ok_or("productions must be arrays")?;
            let prods: Vec<String> = arr
                .iter()
                .map(|x| x.as_str().unwrap_or("").to_string())
                .collect();
            rules.insert(k.clone(), prods);
        }
        Ok(Grammar { rules })
    }

    pub fn expand(&self, start: &str, max_depth: usize) -> String {
        let mut rng = rand::thread_rng();
        self.expand_rec(start, max_depth, &mut rng)
    }

    fn expand_rec(&self, sym: &str, depth: usize, rng: &mut impl Rng) -> String {
        if depth == 0 || !self.rules.contains_key(sym) {
            return sym.to_string();
        }
        let prods = &self.rules[sym];
        let choice = &prods[rng.gen_range(0..prods.len())];

        let mut out = String::new();
        let mut rest = choice.as_str();
        while let Some(start) = rest.find('<') {
            out.push_str(&rest[..start]);
            let rel_end = rest[start..].find('>').map(|e| start + e + 1).unwrap_or(rest.len());
            let inner = &rest[start + 1..rel_end - 1];
            out.push_str(&self.expand_rec(&format!("<{inner}>"), depth - 1, rng));
            rest = &rest[rel_end..];
        }
        out.push_str(rest);
        out
    }
}
