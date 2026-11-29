//! Small glob matcher: `*` matches any run of characters (also empty), `?`
//! matches one character. Matching is case-insensitive, because GitHub
//! owner and repository names are case-insensitive.

pub fn matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn globs() {
        assert!(matches("*", ""));
        assert!(matches("*", "anything"));
        assert!(matches("pull_request.*", "pull_request.opened"));
        assert!(!matches("pull_request.*", "pull_request"));
        assert!(matches("catalystcommunity/*", "CatalystCommunity/Mercury"));
        assert!(!matches("catalystcommunity/*", "other/mercury"));
        assert!(matches("*.opened", "issues.opened"));
        assert!(matches("issue?.opened", "issues.opened"));
        assert!(matches("a*b*c", "aXXbYYc"));
        assert!(!matches("a*b*c", "aXXbYY"));
        assert!(matches("push", "push"));
        assert!(!matches("push", "pushed"));
    }
}
