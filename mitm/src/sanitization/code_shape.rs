use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeLanguage {
    Rust,
    JavaScript,
    Python,
    Java,
    Go,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CodeShapeReport {
    pub source_like: bool,
    pub language: Option<CodeLanguage>,
    pub parse_errors_before: Option<usize>,
    pub parse_errors_after: Option<usize>,
    pub parse_error_delta: i32,
}

pub fn analyze_code_shape(before: &str, after: &str) -> CodeShapeReport {
    let Some(language) = detect_language(before) else {
        return CodeShapeReport::default();
    };
    let before_errors = parse_error_count(before, language);
    let after_errors = parse_error_count(after, language);
    CodeShapeReport {
        source_like: true,
        language: Some(language),
        parse_errors_before: before_errors,
        parse_errors_after: after_errors,
        parse_error_delta: match (before_errors, after_errors) {
            (Some(before), Some(after)) => after as i32 - before as i32,
            _ => 0,
        },
    }
}

pub fn looks_like_source_code(text: &str) -> bool {
    detect_language(text).is_some()
}

pub fn span_is_inside_tree_sitter_string(text: &str, start: usize, end: usize) -> bool {
    span_is_inside_node_kind(text, start, end, is_string_literal_kind)
}

pub fn span_is_inside_tree_sitter_comment(text: &str, start: usize, end: usize) -> bool {
    span_is_inside_node_kind(text, start, end, |kind| kind.contains("comment"))
}

pub fn span_is_protected_code_shape(text: &str, start: usize, end: usize) -> bool {
    let Some(language) = detect_language(text) else {
        return false;
    };
    if span_is_inside_tree_sitter_string(text, start, end)
        || span_is_inside_tree_sitter_comment(text, start, end)
    {
        return false;
    }
    let candidate = text.get(start..end).unwrap_or_default();
    if is_language_keyword(candidate, language) {
        return true;
    }
    let Some(tree) = parse(text, language) else {
        return false;
    };
    let Some(node) = smallest_covering_node(tree.root_node(), start, end) else {
        return false;
    };
    let kind = node.kind();
    if is_protected_identifier_kind(kind) {
        return true;
    }
    let mut parent = node.parent();
    while let Some(current) = parent {
        if is_import_or_package_kind(current.kind()) || is_type_declaration_kind(current.kind()) {
            return true;
        }
        if current.kind().contains("assignment") || current.kind().contains("literal") {
            return false;
        }
        parent = current.parent();
    }
    false
}

fn span_is_inside_node_kind(
    text: &str,
    start: usize,
    end: usize,
    predicate: impl Fn(&str) -> bool,
) -> bool {
    let Some(language) = detect_language(text) else {
        return false;
    };
    let Some(tree) = parse(text, language) else {
        return false;
    };
    let mut cursor = tree.root_node().walk();
    let mut stack = tree.root_node().children(&mut cursor).collect::<Vec<_>>();
    while let Some(node) = stack.pop() {
        if node.start_byte() <= start && end <= node.end_byte() && predicate(node.kind()) {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.start_byte() <= end && child.end_byte() >= start {
                stack.push(child);
            }
        }
    }
    false
}

fn smallest_covering_node<'a>(
    node: tree_sitter::Node<'a>,
    start: usize,
    end: usize,
) -> Option<tree_sitter::Node<'a>> {
    if node.start_byte() > start || node.end_byte() < end {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = smallest_covering_node(child, start, end) {
            return Some(found);
        }
    }
    Some(node)
}

fn detect_language(text: &str) -> Option<CodeLanguage> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("package main")
        || lower.contains("func ")
        || lower.contains("type ") && lower.contains("struct")
    {
        return Some(CodeLanguage::Go);
    }
    if lower.contains("class ")
        || lower.contains("@service")
        || lower.contains("@restcontroller")
        || lower.contains("public ")
        || lower.contains("private ")
    {
        return Some(CodeLanguage::Java);
    }
    if lower.contains("fn ")
        || lower.contains("impl ")
        || lower.contains("struct ")
        || lower.contains("use ")
        || lower.contains("let ")
    {
        return Some(CodeLanguage::Rust);
    }
    if lower.contains("def ") || lower.contains("__init__") || lower.contains("requests.") {
        return Some(CodeLanguage::Python);
    }
    if lower.contains("const ")
        || lower.contains("function ")
        || lower.contains("=>")
        || lower.contains("require(")
    {
        return Some(CodeLanguage::JavaScript);
    }
    None
}

fn parse_error_count(text: &str, language: CodeLanguage) -> Option<usize> {
    let tree = parse(text, language)?;
    let mut count = 0usize;
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            count += 1;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    Some(count)
}

fn parse(text: &str, language: CodeLanguage) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    let set_language = match language {
        CodeLanguage::Rust => parser.set_language(&tree_sitter_rust::LANGUAGE.into()),
        CodeLanguage::JavaScript => parser.set_language(&tree_sitter_javascript::LANGUAGE.into()),
        CodeLanguage::Python => parser.set_language(&tree_sitter_python::LANGUAGE.into()),
        CodeLanguage::Java => parser.set_language(&tree_sitter_java::LANGUAGE.into()),
        CodeLanguage::Go => parser.set_language(&tree_sitter_go::LANGUAGE.into()),
    };
    set_language.ok()?;
    parser.parse(text, None)
}

fn is_string_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "raw_string_literal_content"
    )
}

fn is_protected_identifier_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "field_identifier"
            | "property_identifier"
            | "type_identifier"
            | "scoped_identifier"
            | "namespace_identifier"
            | "package_identifier"
            | "module_identifier"
    )
}

fn is_import_or_package_kind(kind: &str) -> bool {
    kind.contains("import")
        || kind.contains("package")
        || kind.contains("namespace")
        || kind.contains("module")
        || kind.contains("use_declaration")
}

fn is_type_declaration_kind(kind: &str) -> bool {
    kind.contains("class_declaration")
        || kind.contains("interface_declaration")
        || kind.contains("struct_item")
        || kind.contains("struct_declaration")
        || kind.contains("enum")
        || kind.contains("type_declaration")
        || kind.contains("method_declaration")
        || kind.contains("function_declaration")
}

fn is_language_keyword(value: &str, language: CodeLanguage) -> bool {
    let value = value.trim();
    if value.is_empty() || value.len() > 32 {
        return false;
    }
    match language {
        CodeLanguage::Rust => matches!(
            value,
            "as" | "async"
                | "await"
                | "break"
                | "const"
                | "continue"
                | "crate"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "Self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
        ),
        CodeLanguage::JavaScript => matches!(
            value,
            "const"
                | "let"
                | "var"
                | "function"
                | "return"
                | "class"
                | "import"
                | "export"
                | "from"
                | "if"
                | "else"
                | "await"
                | "async"
                | "new"
                | "this"
                | "true"
                | "false"
        ),
        CodeLanguage::Python => matches!(
            value,
            "def"
                | "class"
                | "return"
                | "import"
                | "from"
                | "if"
                | "else"
                | "elif"
                | "for"
                | "while"
                | "try"
                | "except"
                | "with"
                | "as"
                | "True"
                | "False"
                | "None"
        ),
        CodeLanguage::Java => matches!(
            value,
            "abstract"
                | "boolean"
                | "break"
                | "byte"
                | "case"
                | "catch"
                | "char"
                | "class"
                | "const"
                | "continue"
                | "default"
                | "do"
                | "double"
                | "else"
                | "enum"
                | "extends"
                | "final"
                | "finally"
                | "float"
                | "for"
                | "if"
                | "implements"
                | "import"
                | "instanceof"
                | "int"
                | "interface"
                | "long"
                | "new"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "return"
                | "short"
                | "static"
                | "strictfp"
                | "super"
                | "switch"
                | "synchronized"
                | "this"
                | "throw"
                | "throws"
                | "transient"
                | "try"
                | "void"
                | "volatile"
                | "while"
                | "String"
        ),
        CodeLanguage::Go => matches!(
            value,
            "break"
                | "default"
                | "func"
                | "interface"
                | "select"
                | "case"
                | "defer"
                | "go"
                | "map"
                | "struct"
                | "chan"
                | "else"
                | "goto"
                | "package"
                | "switch"
                | "const"
                | "fallthrough"
                | "if"
                | "range"
                | "type"
                | "continue"
                | "for"
                | "import"
                | "return"
                | "var"
                | "string"
                | "error"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        analyze_code_shape, span_is_inside_tree_sitter_string, span_is_protected_code_shape,
    };

    #[test]
    fn parses_java_and_go_without_new_errors_after_value_replacement() {
        let java_before = r#"class TransferService {
    private static final String SERVICE_JWT = "eyJ.secret";
    String clientId = request.clientId();
}"#;
        let java_after = java_before.replace("eyJ.secret", "__GWV1_JWT_TOKEN_0001_ABCD__");
        let java = analyze_code_shape(java_before, &java_after);
        assert!(java.source_like);
        assert!(java.parse_error_delta <= 0);

        let github_token = ["gh", "p_", "1234567890abcdef1234567890abcdef"].concat();
        let go_before = format!(
            r#"package main
func send() {{
    token := "{github_token}"
    _ = token
}}"#
        );
        let go_after = go_before.replace(&github_token, "__GWV1_GITHUB_TOKEN_0001_ABCD__");
        let go = analyze_code_shape(&go_before, &go_after);
        assert!(go.source_like);
        assert!(go.parse_error_delta <= 0);
    }

    #[test]
    fn detects_tree_sitter_string_literal_spans() {
        let text = r#"class A { String password = "SuperSecret123"; }"#;
        let start = text.find("SuperSecret123").unwrap();
        let end = start + "SuperSecret123".len();

        assert!(span_is_inside_tree_sitter_string(text, start, end));
        assert!(!span_is_inside_tree_sitter_string(text, 17, 25));
    }

    #[test]
    fn protects_identifiers_keywords_imports_and_types() {
        let text = r#"package uz.bank.mobile;
import java.util.List;
class TransferService {
    private String clientId;
    void send(Request request) {
        String phone = "+998 90 123 45 67";
        request.customer().passport();
    }
}"#;

        let class_start = text.find("TransferService").unwrap();
        assert!(span_is_protected_code_shape(
            text,
            class_start,
            class_start + "TransferService".len()
        ));
        let string_start = text.find("String clientId").unwrap();
        assert!(span_is_protected_code_shape(
            text,
            string_start,
            string_start + "String".len()
        ));
        let client_start = text.find("clientId").unwrap();
        assert!(span_is_protected_code_shape(
            text,
            client_start,
            client_start + "clientId".len()
        ));
        let phone_start = text.find("+998").unwrap();
        assert!(!span_is_protected_code_shape(
            text,
            phone_start,
            phone_start + "+998 90 123 45 67".len()
        ));
    }
}
