use tree_sitter::{Node, Parser};

use crate::scanner::{
    Finding,
    context::ContextSignals,
    policy_graph::{AstSecretKind, ast_secret_finding},
};

#[derive(Clone)]
pub struct AstScanner;

impl AstScanner {
    pub fn new() -> Self {
        Self
    }

    pub fn scan(&self, text: &str, findings: &mut Vec<Finding>) {
        if text.len() > 200_000 {
            return;
        }
        for language in languages_for_text(text) {
            scan_language(text, language, findings);
        }
    }
}

#[derive(Clone, Copy)]
enum AstLanguage {
    Rust,
    JavaScript,
    Python,
}

fn languages_for_text(text: &str) -> Vec<AstLanguage> {
    let lower = text.to_lowercase();
    let mut langs = Vec::new();
    if lower.contains("fn ")
        || lower.contains("let ")
        || lower.contains("impl ")
        || lower.contains("struct ")
        || lower.contains("use ")
    {
        langs.push(AstLanguage::Rust);
    }
    if lower.contains("const ")
        || lower.contains("let ")
        || lower.contains("function ")
        || lower.contains("=>")
        || lower.contains("require(")
    {
        langs.push(AstLanguage::JavaScript);
    }
    if lower.contains("def ")
        || lower.contains("import ")
        || lower.contains("__init__")
        || lower.contains("requests.")
    {
        langs.push(AstLanguage::Python);
    }
    langs
}

fn scan_language(text: &str, language: AstLanguage, findings: &mut Vec<Finding>) {
    let mut parser = Parser::new();
    let set_language = match language {
        AstLanguage::Rust => parser.set_language(&tree_sitter_rust::LANGUAGE.into()),
        AstLanguage::JavaScript => parser.set_language(&tree_sitter_javascript::LANGUAGE.into()),
        AstLanguage::Python => parser.set_language(&tree_sitter_python::LANGUAGE.into()),
    };
    if set_language.is_err() {
        return;
    }
    let Some(tree) = parser.parse(text, None) else {
        return;
    };
    let root = tree.root_node();
    walk(text, root, findings);
}

fn walk(text: &str, node: Node<'_>, findings: &mut Vec<Finding>) {
    if is_string_literal(node) {
        inspect_string_literal(text, node, findings);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk(text, child, findings);
    }
}

fn inspect_string_literal(text: &str, node: Node<'_>, findings: &mut Vec<Finding>) {
    if !text.is_char_boundary(node.start_byte()) || !text.is_char_boundary(node.end_byte()) {
        return;
    }
    let literal = &text[node.start_byte()..node.end_byte()];
    let Some((inner_start_offset, inner_end_offset, inner)) = string_inner(literal) else {
        return;
    };
    if inner.len() < 4 {
        return;
    }

    let context_start = text[..node.start_byte()]
        .rfind('\n')
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let context_start = floor_char_boundary(text, context_start);
    let context_end = floor_char_boundary(text, node.start_byte());
    let context_text = &text[context_start..context_end];
    let Some(kind) = AstSecretKind::from_context(context_text, inner) else {
        return;
    };

    let start = node.start_byte() + inner_start_offset;
    let end = node.start_byte() + inner_end_offset;
    let context = ContextSignals::from_text_at(text, start, end);
    findings.push(ast_secret_finding(kind, start, end, inner, &context));
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn is_string_literal(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string_literal" | "interpreted_string_literal" | "raw_string_literal"
    )
}

fn string_inner(literal: &str) -> Option<(usize, usize, &str)> {
    let bytes = literal.as_bytes();
    if bytes.len() < 2 {
        return None;
    }

    if literal.starts_with("r#\"") {
        let start = literal.find('"')? + 1;
        let end = literal.rfind('"')?;
        return Some((start, end, &literal[start..end]));
    }

    let quote = bytes[0] as char;
    if quote == '"' || quote == '\'' || quote == '`' {
        let end = literal.rfind(quote)?;
        if end > 0 {
            return Some((1, end, &literal[1..end]));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::scanner::{FindingType, ast::AstScanner};

    #[test]
    fn detects_short_secret_from_ast_context() {
        let scanner = AstScanner::new();
        let mut findings = Vec::new();
        scanner.scan(r#"fn main() { let api_key = "abc123"; }"#, &mut findings);

        assert!(findings.iter().any(|finding| {
            finding.finding_type == FindingType::Secret
                && finding.subtype == "ast_token"
                && finding.matched_text == "abc123"
        }));
    }
}
