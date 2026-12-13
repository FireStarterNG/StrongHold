#!/usr/bin/env python3
"""Linux-side static contract & Swift concurrency auditor for StrongHold iOS (`mobile/ios/`).

Enforces five mechanical guardrails without requiring macOS/Xcode, and executes built-in
negative mutation self-tests on every run so no check can silently regress into a no-op:
1. `mobile/ios/project.yml` `SWIFT_VERSION` is `"5.0"` or `"6.0"` (never a compiler point version like `"5.10"`).
2. `SecureEnclaveCustody.swift` pairs `#if !targetEnvironment(simulator)` with `#else` before any
   non-Secure-Enclave key generation fallback so physical iPhones never fall back to software keys.
3. Every `stronghold_*` C symbol referenced in `mobile/ios/Sources/StrongHoldApp/*.swift` is declared in
   `mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h` and defined with `#[unsafe(no_mangle)]`
   in `crates/stronghold-ffi/src/lib.rs`.
4. Every `static func` declared inside any `@MainActor` class across `mobile/ios/Sources/StrongHoldApp/*.swift`
   is marked `nonisolated` if invoked inside `Task.detached` (including inside `\\(...)` string interpolations!).
5. `Task.detached` closures never return an untyped implicit member `(.failure(...), ...)` tuple element.
"""

from pathlib import Path
import re
import sys


REPO_ROOT = Path(__file__).resolve().parent.parent


def _strip_swift(src: str, i: int, in_interpolation: bool) -> tuple[list[str], int]:
    """Blanks comments and literal string text while preserving line structure, braces,
    and executable code inside `\\(...)` string interpolations."""
    out: list[str] = []
    n = len(src)
    depth = 0
    while i < n:
        ch = src[i]
        if in_interpolation and ch == "(":
            depth += 1
        elif in_interpolation and ch == ")":
            if depth == 0:
                return out, i + 1
            depth -= 1

        if src.startswith("//", i):
            nl = src.find("\n", i)
            if nl == -1:
                return out, n
            out.append("\n")
            i = nl + 1
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                return out, n
            out.extend("\n" for c in src[i:end + 2] if c == "\n")
            i = end + 2
        elif ch == '"':
            delim = '"""' if src.startswith('"""', i) else '"'
            i += len(delim)
            out.append('"')
            while i < n and not src.startswith(delim, i):
                if src.startswith("\\(", i):
                    inner, i = _strip_swift(src, i + 2, True)
                    out.append(" (" + "".join(inner) + ") ")
                elif src[i] == "\\" and i + 1 < n:
                    if src[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += len(delim)
            out.append('"')
        else:
            out.append(ch)
            i += 1
    return out, i


def strip_swift_comments_and_strings(src: str) -> str:
    out, _ = _strip_swift(src, 0, False)
    return "".join(out)


def extract_brace_block(text: str, open_brace_idx: int) -> str:
    depth = 0
    for idx in range(open_brace_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx:idx + 1]
    raise ValueError("check-ios-static: unbalanced braces in Swift source")


def validate_swift_version_text(proj_yml: str) -> None:
    matches = re.findall(r'^\s*SWIFT_VERSION:\s*"?([^"\s#]+)"?\s*$', proj_yml, flags=re.MULTILINE)
    if not matches:
        raise ValueError("check-ios-static: SWIFT_VERSION missing from mobile/ios/project.yml")
    allowed = {"5.0", "6.0"}
    for ver in matches:
        if ver not in allowed:
            raise ValueError(
                f"check-ios-static: invalid SWIFT_VERSION '{ver}' in mobile/ios/project.yml "
                f"(Xcode accepts language modes {sorted(allowed)}, not compiler point versions)"
            )


def validate_infoplist_setting_text(proj_yml: str) -> None:
    stripped_lines = [re.sub(r"#.*$", "", line) for line in proj_yml.splitlines()]
    cleaned = "\n".join(stripped_lines)

    has_infoplist_under_settings = False
    settings_indent: int | None = None
    for line in stripped_lines:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if settings_indent is not None and indent <= settings_indent:
            settings_indent = None
        if re.match(r"^\s*settings:\s*$", line):
            settings_indent = indent
            continue
        if settings_indent is not None and re.match(r'^\s*INFOPLIST_FILE:\s*"?Info\.plist"?\s*$', line):
            has_infoplist_under_settings = True

    if not has_infoplist_under_settings:
        raise ValueError(
            "check-ios-static: mobile/ios/project.yml must declare `INFOPLIST_FILE: Info.plist` under `settings:`"
        )

    if re.search(r'^\s*info:\s*\{[^}]*\bpath:\s*"?Info\.plist"?', cleaned, flags=re.MULTILINE):
        raise ValueError(
            "check-ios-static: mobile/ios/project.yml declares an inline `info:` block with `path: Info.plist`, "
            "which causes `xcodegen generate` to clobber the tracked Info.plist"
        )

    info_indent: int | None = None
    for line in stripped_lines:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if info_indent is not None:
            if indent <= info_indent:
                info_indent = None
            elif re.match(r'^\s*path:\s*"?Info\.plist"?\s*$', line):
                raise ValueError(
                    "check-ios-static: mobile/ios/project.yml declares an `info:` block with `path: Info.plist`, "
                    "which causes `xcodegen generate` to clobber the tracked Info.plist"
                )
        if re.match(r"^\s*info:\s*$", line):
            info_indent = indent


def validate_secure_enclave_text(raw_swift: str) -> None:
    se_src = strip_swift_comments_and_strings(raw_swift)
    fn_match = re.search(r"\bfunc\s+createHardwareKey\b[^{]*\{", se_src)
    if not fn_match:
        raise ValueError("check-ios-static: createHardwareKey() not found in SecureEnclaveCustody.swift")
    body = extract_brace_block(se_src, fn_match.end() - 1)

    directive_pattern = re.compile(
        r"^\s*(#if\s+!targetEnvironment\(simulator\)|#else\b|#endif\b)",
        flags=re.MULTILINE,
    )
    directives = [
        m.group(1).split()[0] if not m.group(1).startswith("#if") else "#if_not_sim"
        for m in directive_pattern.finditer(body)
    ]
    if directives != ["#if_not_sim", "#else", "#endif"]:
        raise ValueError(
            "check-ios-static: SecureEnclaveCustody.createHardwareKey must pair "
            f"`#if !targetEnvironment(simulator)` with `#else` ... `#endif` (found {directives})"
        )

    else_pos = body.index("#else")
    endif_pos = body.index("#endif")
    after_endif = body[endif_pos:]
    if "SecKeyCreateRandomKey" in after_endif:
        raise ValueError(
            "check-ios-static: SecKeyCreateRandomKey fallback found outside `#else ... #endif` simulator block"
        )
    device_branch = body[:else_pos]
    if "kSecAttrTokenIDSecureEnclave" not in device_branch or "throw " not in device_branch:
        raise ValueError(
            "check-ios-static: device branch of createHardwareKey must require kSecAttrTokenIDSecureEnclave and throw on failure"
        )


def validate_c_abi_symbols_texts(swift_sources: list[str], header_src: str, rust_src: str) -> None:
    referenced: set[str] = set()
    for raw in swift_sources:
        cleaned = strip_swift_comments_and_strings(raw)
        for sym in re.findall(r"\b(stronghold_[a-zA-Z0-9_]+)\s*\(", cleaned):
            referenced.add(sym)

    if not referenced:
        raise ValueError("check-ios-static: found 0 stronghold_* C-ABI calls in Swift sources")

    header_syms = set(re.findall(r"\b(stronghold_[a-zA-Z0-9_]+)\s*\(", header_src))
    rust_syms = set(
        re.findall(
            r'#\[unsafe\(no_mangle\)\]\s*pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(stronghold_[a-zA-Z0-9_]+)\b',
            rust_src,
        )
    )

    missing_in_header = sorted(referenced - header_syms)
    if missing_in_header:
        raise ValueError(
            f"check-ios-static: Swift references C symbols missing from stronghold_ffi.h: {missing_in_header}"
        )
    missing_in_rust = sorted(referenced - rust_syms)
    if missing_in_rust:
        raise ValueError(
            f"check-ios-static: Swift references C symbols missing #[unsafe(no_mangle)] in stronghold-ffi: {missing_in_rust}"
        )


def collect_mainactor_statics(swift_files_and_texts: list[tuple[str, str]]) -> dict[tuple[str, str], bool]:
    """Collects `(TypeName, funcName) -> is_nonisolated` across all `@MainActor` classes/structs."""
    table: dict[tuple[str, str], bool] = {}
    type_pattern = re.compile(
        r"@MainActor\s+(?:public\s+|internal\s+|private\s+|final\s+)*(?:class|struct)\s+([A-Za-z0-9_]+)\b[^{]*\{",
        flags=re.DOTALL,
    )
    fn_pattern = re.compile(
        r"((?:(?:nonisolated|private|public|internal|fileprivate|final)\s+)*)static\s+func\s+([a-zA-Z0-9_]+)\b"
    )
    for _, raw in swift_files_and_texts:
        cleaned = strip_swift_comments_and_strings(raw)
        for tm in type_pattern.finditer(cleaned):
            tname = tm.group(1)
            tbody = extract_brace_block(cleaned, tm.end() - 1)
            for fm in fn_pattern.finditer(tbody):
                mods = fm.group(1).split()
                fname = fm.group(2)
                table[(tname, fname)] = ("nonisolated" in mods)
    return table


def validate_mainactor_detached_statics_all(swift_files_and_texts: list[tuple[str, str]]) -> int:
    global_statics = collect_mainactor_statics(swift_files_and_texts)
    type_pattern = re.compile(
        r"@MainActor\s+(?:public\s+|internal\s+|private\s+|final\s+)*(?:class|struct)\s+([A-Za-z0-9_]+)\b[^{]*\{",
        flags=re.DOTALL,
    )
    checked_types = 0
    for file_label, raw_swift in swift_files_and_texts:
        cleaned = strip_swift_comments_and_strings(raw_swift)
        for cls_match in type_pattern.finditer(cleaned):
            checked_types += 1
            cls_name = cls_match.group(1)
            cls_body = extract_brace_block(cleaned, cls_match.end() - 1)

            detached_blocks: list[str] = []
            for det_match in re.finditer(r"\bTask\.detached\b[^{]*\{", cls_body):
                blk = extract_brace_block(cls_body, det_match.end() - 1)
                detached_blocks.append(blk)
                if re.search(r"\breturn\s*\((?:[^{};]*?[,:\s])?\s*\.failure\s*\(", blk):
                    raise ValueError(
                        f"check-ios-static: untyped `.failure(...)` inside tuple in Task.detached in {file_label}"
                    )

            violations: list[str] = []
            for (owner_type, fn_name), is_nonisolated in sorted(global_statics.items()):
                if is_nonisolated:
                    continue
                if owner_type == cls_name:
                    call_re = re.compile(rf"(?:\bSelf\.|\b{re.escape(cls_name)}\.|\b){re.escape(fn_name)}\s*\(")
                else:
                    call_re = re.compile(rf"\b{re.escape(owner_type)}\.{re.escape(fn_name)}\s*\(")
                if any(call_re.search(blk) for blk in detached_blocks):
                    violations.append(f"{owner_type}.{fn_name}")

            if violations:
                raise ValueError(
                    f"check-ios-static: @MainActor static func(s) in {file_label} called inside "
                    f"Task.detached without `nonisolated`: {violations}"
                )
    return checked_types


def validate_mainactor_detached_statics_text(raw_swift: str, file_label: str) -> int:
    return validate_mainactor_detached_statics_all([(file_label, raw_swift)])


def run_mutation_self_tests() -> None:
    """Proves every static check turns red on broken mutations (including inside string interpolations)."""
    def must_fail(fn, *args) -> None:
        try:
            fn(*args)
        except ValueError:
            return
        raise SystemExit(f"check-ios-static SELF-TEST FAILED: {fn.__name__} did not reject broken fixture")

    must_fail(validate_swift_version_text, 'settings:\n  base:\n    SWIFT_VERSION: "5.10"\n')
    must_fail(
        validate_secure_enclave_text,
        "class C { func createHardwareKey() throws -> Int {\n"
        "#if !targetEnvironment(simulator)\nlet _ = kSecAttrTokenIDSecureEnclave\n#endif\n"
        "return SecKeyCreateRandomKey()\n} }",
    )
    must_fail(
        validate_c_abi_symbols_texts,
        ["func f() { stronghold_missing_symbol() }"],
        "void stronghold_zeroize_now(void);",
        '#[unsafe(no_mangle)] pub extern "C" fn stronghold_zeroize_now() {}',
    )
    must_fail(
        validate_mainactor_detached_statics_text,
        '@MainActor public final class DemoVM {\n'
        '  private static func fmt(_ x: Int) -> String { "\\(x)" }\n'
        '  func run() { Task.detached { let msg = "progress \\(Self.fmt(42))"; _ = msg } }\n'
        '}',
        "self_test_interpolation.swift",
    )
    must_fail(
        validate_mainactor_detached_statics_text,
        '@MainActor final class DemoVM2 {\n'
        '  func run() { Task.detached { return (.failure("err"), [Int]()) } }\n'
        '}',
        "self_test_tuple_first.swift",
    )
    must_fail(
        validate_mainactor_detached_statics_text,
        '@MainActor final class DemoVM3 {\n'
        '  func run() { Task.detached { return (0, res: .failure("err")) } }\n'
        '}',
        "self_test_tuple_second.swift",
    )
    must_fail(
        validate_mainactor_detached_statics_text,
        '@MainActor struct HelperType {\n'
        '  static\n  func bad() -> Int { 1 }\n'
        '}\n'
        '@MainActor final class CallerVM {\n'
        '  func run() { Task.detached { _ = HelperType.bad() } }\n'
        '}',
        "self_test_cross_type_multiline.swift",
    )
    must_fail(
        validate_infoplist_setting_text,
        "targets:\n"
        "  StrongHold:\n"
        "    info:\n"
        "      path: Info.plist\n"
        "    settings:\n"
        "      base:\n"
        "        INFOPLIST_FILE: Info.plist\n",
    )
    must_fail(
        validate_infoplist_setting_text,
        "targets:\n"
        "  StrongHold:\n"
        "    settings:\n"
        "      base:\n"
        "        PRODUCT_NAME: StrongHold\n",
    )
    must_fail(
        validate_infoplist_setting_text,
        "targets:\n"
        "  StrongHold:\n"
        "    INFOPLIST_FILE: Info.plist\n",
    )


def main() -> int:
    run_mutation_self_tests()
    try:
        proj_yml = (REPO_ROOT / "mobile/ios/project.yml").read_text(encoding="utf-8")
        validate_swift_version_text(proj_yml)
        validate_infoplist_setting_text(proj_yml)
        validate_secure_enclave_text(
            (REPO_ROOT / "mobile/ios/Sources/StrongHoldApp/SecureEnclaveCustody.swift").read_text(encoding="utf-8")
        )

        swift_dir = REPO_ROOT / "mobile/ios/Sources/StrongHoldApp"
        swift_files = sorted(swift_dir.glob("*.swift"))
        swift_texts = [p.read_text(encoding="utf-8") for p in swift_files]
        validate_c_abi_symbols_texts(
            swift_texts,
            (REPO_ROOT / "mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h").read_text(encoding="utf-8"),
            (REPO_ROOT / "crates/stronghold-ffi/src/lib.rs").read_text(encoding="utf-8"),
        )

        total_mainactor_types = validate_mainactor_detached_statics_all(
            [(p.name, text) for p, text in zip(swift_files, swift_texts)]
        )
        if total_mainactor_types == 0:
            raise ValueError("check-ios-static: found 0 @MainActor types across Swift sources")
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    print(
        "ios-static OK (10 mutation self-tests, SWIFT_VERSION, INFOPLIST_FILE XcodeGen guard, "
        "SecureEnclave #else guard, C-ABI symbols, cross-type @MainActor nonisolated statics incl. string interpolations)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
