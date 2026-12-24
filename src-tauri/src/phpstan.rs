//! PHPStan errors already on main shouldn't block updates, so its results are
//! compared with main's instead of having to be clean.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde_json::Value;

/// Splits a composer script into the commands it runs, so PHPStan can be
/// handled on its own, and leaves out `composer audit`. That fails whenever main
/// is vulnerable, which would block the fix; the pipeline does its own audit
/// before and after each update instead.
///
/// Returns `None` if the script uses neither, or uses something only Composer
/// can run; the script is then run as it is.
pub fn split_script(scripts: &Value, name: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    expand(scripts, name, 0, &mut out)?;
    let all = out.len();
    out.retain(|c| !is_audit(c));
    (out.len() < all || out.iter().any(|c| is_phpstan(c))).then_some(out)
}

fn expand(scripts: &Value, name: &str, depth: u8, out: &mut Vec<String>) -> Option<()> {
    if depth > 8 {
        return None;
    }
    let entries = match &scripts[name] {
        Value::String(s) => vec![s.as_str()],
        Value::Array(a) => a.iter().map(Value::as_str).collect::<Option<_>>()?,
        _ => return None,
    };
    for entry in entries {
        if entry == "Composer\\Config::disableProcessTimeout" {
            continue; // Composer isn't timing these commands.
        } else if let Some(php) = entry.strip_prefix("@php ") {
            out.push(format!("php {php}"));
        } else if let Some(args) = entry.strip_prefix("@composer ") {
            out.push(format!("composer {args}"));
        } else if let Some(other) = entry.strip_prefix('@') {
            expand(scripts, other, depth + 1, out)?;
        } else if entry.contains("::") && !entry.contains(' ') {
            return None; // A PHP callback.
        } else {
            out.push(entry.to_string());
        }
    }
    Some(())
}

/// Whether a command is PHPStan alone, so that options can be added to its end.
pub fn is_phpstan(command: &str) -> bool {
    command.contains("phpstan") && is_single(command)
}

fn is_audit(command: &str) -> bool {
    command.split_whitespace().take(2).eq(["composer", "audit"]) && is_single(command)
}

fn is_single(command: &str) -> bool {
    !command.contains(['|', '&', ';', '>'])
}

/// Reads the JSON report as one line per error. `None` if PHPStan didn't get
/// as far as checking the code.
pub fn errors(json: &str, root: &Path) -> Option<BTreeSet<String>> {
    // Notes can come before the report.
    let report: Value = json.lines().rev().find_map(|l| serde_json::from_str(l.trim()).ok())?;
    if !report["errors"].as_array()?.is_empty() {
        return None;
    }
    let mut out = BTreeSet::new();
    // An empty map is written as `[]`.
    for (file, found) in report["files"].as_object().into_iter().flatten() {
        let file = Path::new(file).strip_prefix(root).unwrap_or(Path::new(file)).display();
        for m in found["messages"].as_array()? {
            out.insert(format!("{file}:{} {}", m["line"], m["message"].as_str()?));
        }
    }
    Some(out)
}

/// The errors main doesn't have. Line numbers don't count, since any edit
/// above an old error moves it.
pub fn new_errors(found: &BTreeSet<String>, known: &BTreeSet<String>) -> Vec<String> {
    let mut left: BTreeMap<String, usize> = BTreeMap::new();
    for error in known {
        *left.entry(without_line(error)).or_default() += 1;
    }
    let mut is_new = |error: &&String| match left.get_mut(&without_line(error)) {
        Some(n) if *n > 0 => {
            *n -= 1;
            false
        }
        _ => true,
    };
    found.iter().filter(|e| is_new(e)).cloned().collect()
}

/// "a.php:12 Message" as "a.php Message".
fn without_line(error: &str) -> String {
    for (at, _) in error.match_indices(':') {
        let Some((line, message)) = error[at + 1..].split_once(' ') else { break };
        if line == "null" || (!line.is_empty() && line.bytes().all(|b| b.is_ascii_digit())) {
            return format!("{} {message}", &error[..at]);
        }
    }
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn splits_laravel_test_script() {
        let scripts = json!({
            "lint:check": ["pint --parallel --test"],
            "types:check": "phpstan analyse",
            "test": ["Composer\\Config::disableProcessTimeout", "@php artisan config:clear --ansi",
                     "@lint:check", "@types:check", "@php artisan test"],
            "plain": ["@php artisan test"],
            "callback": ["phpstan", "App\\Thing::run"],
            "loop": ["@loop"],
        });
        assert_eq!(
            split_script(&scripts, "test").unwrap(),
            ["php artisan config:clear --ansi", "pint --parallel --test", "phpstan analyse", "php artisan test"]
        );
        for name in ["plain", "callback", "loop", "missing"] {
            assert_eq!(split_script(&scripts, name), None, "{name}");
        }
        assert!(!is_phpstan("phpstan analyse && pest"));
    }

    #[test]
    fn leaves_out_composer_audit() {
        let scripts = json!({
            "audit": "composer audit --locked --no-interaction",
            "test": ["@audit", "@php artisan test"],
            "direct": ["@composer audit", "pest"],
            "chained": ["composer audit && pest"],
        });
        assert_eq!(split_script(&scripts, "test").unwrap(), ["php artisan test"]);
        assert_eq!(split_script(&scripts, "direct").unwrap(), ["pest"]);
        // Dropping this would drop the tests too.
        assert_eq!(split_script(&scripts, "chained"), None);
    }

    #[test]
    fn moved_errors_are_not_new() {
        let set = |lines: &[&str]| lines.iter().map(|l| l.to_string()).collect::<BTreeSet<_>>();
        let known = set(&["a.php:10 Old", "a.php:20 Twice", "my file.php:null Odd: 3 x"]);
        assert!(new_errors(&set(&["a.php:14 Old", "a.php:24 Twice", "my file.php:1 Odd: 3 x"]), &known).is_empty());
        assert_eq!(new_errors(&set(&["b.php:10 Old"]), &known), ["b.php:10 Old"]);
        assert_eq!(new_errors(&set(&["a.php:1 Twice", "a.php:2 Twice"]), &known).len(), 1, "one more of the same is new");
    }

    #[test]
    fn reads_reports() {
        let json = r#"{"totals":{"errors":0,"file_errors":1},"files":{"/r/app/A.php":{"errors":1,"messages":
            [{"message":"Cannot cast mixed to string.","line":35,"ignorable":true}]}},"errors":[]}"#
            .replace('\n', "");
        let found = errors(&format!("Note: x\n{json}\n"), Path::new("/r")).unwrap();
        assert_eq!(found.into_iter().collect::<Vec<_>>(), ["app/A.php:35 Cannot cast mixed to string."]);
        assert!(errors(r#"{"totals":{},"files":[],"errors":[]}"#, Path::new("/r")).unwrap().is_empty());
        assert_eq!(errors(r#"{"totals":{},"files":[],"errors":["Bad config"]}"#, Path::new("/r")), None);
        assert_eq!(errors("PHP Fatal error", Path::new("/r")), None);
    }
}
