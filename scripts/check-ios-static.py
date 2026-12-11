#!/usr/bin/env python3
"""Linux-side static contract & Swift concurrency auditor for StrongHold iOS (`mobile/ios/`).

Enforces four mechanical guardrails without requiring macOS/Xcode:
1. `mobile/ios/project.yml` `SWIFT_VERSION` is `"5.0"` or `"6.0"` (never a compiler point version like `"5.10"`).
2. `SecureEnclaveCustody.swift` pairs `#if !targetEnvironment(simulator)` with `#else` before any
   non-Secure-Enclave key generation fallback so physical iPhones never fall back to software keys.
3. Every `stronghold_*` C symbol referenced in `mobile/ios/Sources/StrongHoldApp/*.swift` is declared in
   `mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h` and defined with `#[unsafe(no_mangle)]`
   in `crates/stronghold-ffi/src/lib.rs`.
4. Every `static func` declared inside `@MainActor` `StrongHoldViewModel` is marked `nonisolated`
   if invoked inside `Task.detached`.
"""

from pathlib import Path
import re
import sys


REPO_ROOT = Path(__file__).resolve().parent.parent


def strip_swift_comments_and_strings(src: str) -> str:
    """Replaces comments and string literals with spaces while preserving line structure and braces."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        if src.startswith("//", i):
            nl = src.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        elif src.startswith("/*", i):
            end = src.find("*/", i + 2)
            if end == -1:
                break
            out.extend("\n" for ch in src[i:end + 2] if ch == "\n")
            i = end + 2
        elif src.startswith('"""', i):
            end = src.find('"""', i + 3)
            if end == -1:
                break
            out.extend("\n" for ch in src[i:end + 3] if ch == "\n")
            i = end + 3
        elif src[i] == '"':
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            i += 1
            out.append('""')
        else:
            out.append(src[i])
            i += 1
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
    raise SystemExit("check-ios-static: unbalanced braces in Swift source")


def check_swift_version() -> None:
    proj_yml = (REPO_ROOT / "mobile/ios/project.yml").read_text(encoding="utf-8")
    matches = re.findall(r'^\s*SWIFT_VERSION:\s*"?([^"\s#]+)"?\s*$', proj_yml, flags=re.MULTILINE)
    if not matches:
        raise SystemExit("check-ios-static: SWIFT_VERSION missing from mobile/ios/project.yml")
    allowed = {"5.0", "6.0"}
    for ver in matches:
        if ver not in allowed:
            raise SystemExit(
                f"check-ios-static: invalid SWIFT_VERSION '{ver}' in mobile/ios/project.yml "
                f"(Xcode accepts language modes {sorted(allowed)}, not compiler point versions)"
            )


def check_secure_enclave_else_guard() -> None:
    se_path = REPO_ROOT / "mobile/ios/Sources/StrongHoldApp/SecureEnclaveCustody.swift"
    se_src = strip_swift_comments_and_strings(se_path.read_text(encoding="utf-8"))

    fn_match = re.search(r"\bfunc\s+createHardwareKey\b[^{]*\{", se_src)
    if not fn_match:
        raise SystemExit("check-ios-static: createHardwareKey() not found in SecureEnclaveCustody.swift")
    body = extract_brace_block(se_src, fn_match.end() - 1)

    directive_pattern = re.compile(
        r"^\s*(#if\s+!targetEnvironment\(simulator\)|#else\b|#endif\b)",
        flags=re.MULTILINE,
    )
    directives = [m.group(1).split()[0] if not m.group(1).startswith("#if") else "#if_not_sim"
                  for m in directive_pattern.finditer(body)]
    if directives != ["#if_not_sim", "#else", "#endif"]:
        raise SystemExit(
            f"check-ios-static: SecureEnclaveCustody.createHardwareKey must pair "
            f"`#if !targetEnvironment(simulator)` with `#else` ... `#endif` (found {directives})"
        )

    else_pos = body.index("#else")
    endif_pos = body.index("#endif")
    after_endif = body[endif_pos:]
    if "SecKeyCreateRandomKey" in after_endif:
        raise SystemExit(
            "check-ios-static: SecKeyCreateRandomKey fallback found outside `#else ... #endif` simulator block"
        )
    device_branch = body[:else_pos]
    if "kSecAttrTokenIDSecureEnclave" not in device_branch or "throw " not in device_branch:
        raise SystemExit(
            "check-ios-static: device branch of createHardwareKey must require kSecAttrTokenIDSecureEnclave and throw on failure"
        )


def check_c_abi_symbols() -> None:
    swift_dir = REPO_ROOT / "mobile/ios/Sources/StrongHoldApp"
    header_path = REPO_ROOT / "mobile/ios/Sources/CStrongHoldFfi/include/stronghold_ffi.h"
    rust_ffi_path = REPO_ROOT / "crates/stronghold-ffi/src/lib.rs"

    referenced: set[str] = set()
    for swift_file in sorted(swift_dir.glob("*.swift")):
        cleaned = strip_swift_comments_and_strings(swift_file.read_text(encoding="utf-8"))
        for sym in re.findall(r"\b(stronghold_[a-zA-Z0-9_]+)\s*\(", cleaned):
            referenced.add(sym)

    if not referenced:
        raise SystemExit("check-ios-static: found 0 stronghold_* C-ABI calls in Swift sources")

    header_src = header_path.read_text(encoding="utf-8")
    header_syms = set(re.findall(r"\b(stronghold_[a-zA-Z0-9_]+)\s*\(", header_src))

    rust_src = rust_ffi_path.read_text(encoding="utf-8")
    rust_syms = set(
        re.findall(
            r"#\[unsafe\(no_mangle\)\]\s*pub\s+(?:unsafe\s+)?extern\s+\"C\"\s+fn\s+(stronghold_[a-zA-Z0-9_]+)\b",
            rust_src,
        )
    )

    missing_in_header = sorted(referenced - header_syms)
    if missing_in_header:
        raise SystemExit(
            f"check-ios-static: Swift references C symbols missing from stronghold_ffi.h: {missing_in_header}"
        )
    missing_in_rust = sorted(referenced - rust_syms)
    if missing_in_rust:
        raise SystemExit(
            f"check-ios-static: Swift references C symbols missing #[unsafe(no_mangle)] in stronghold-ffi: {missing_in_rust}"
        )


def check_viewmodel_nonisolated_statics() -> None:
    vm_path = REPO_ROOT / "mobile/ios/Sources/StrongHoldApp/StrongHoldViewModel.swift"
    cleaned = strip_swift_comments_and_strings(vm_path.read_text(encoding="utf-8"))

    cls_match = re.search(
        r"@MainActor\s+(?:public\s+)?(?:final\s+)?class\s+StrongHoldViewModel\b[^{]*\{",
        cleaned,
    )
    if not cls_match:
        raise SystemExit("check-ios-static: @MainActor StrongHoldViewModel declaration not found")

    cls_body = extract_brace_block(cleaned, cls_match.end() - 1)

    # Map every `static func <name>` in StrongHoldViewModel -> whether `nonisolated` precedes it.
    static_funcs: dict[str, bool] = {}
    for line in cls_body.splitlines():
        m = re.search(r"\bstatic\s+func\s+([a-zA-Z0-9_]+)\b", line)
        if m:
            fn_name = m.group(1)
            prefix = line[:m.start()]
            static_funcs[fn_name] = ("nonisolated" in prefix.split())

    detached_blocks: list[str] = []
    for det_match in re.finditer(r"\bTask\.detached\b[^{]*\{", cls_body):
        detached_blocks.append(extract_brace_block(cls_body, det_match.end() - 1))

    violations: list[str] = []
    for fn_name, is_nonisolated in sorted(static_funcs.items()):
        call_re = re.compile(rf"(?:\bSelf\.|\bStrongHoldViewModel\.|\b){re.escape(fn_name)}\s*\(")
        called_in_detached = any(call_re.search(blk) for blk in detached_blocks)
        if called_in_detached and not is_nonisolated:
            violations.append(fn_name)

    if violations:
        raise SystemExit(
            "check-ios-static: @MainActor StrongHoldViewModel static func(s) called inside "
            f"Task.detached without `nonisolated`: {violations}"
        )


def main() -> int:
    check_swift_version()
    check_secure_enclave_else_guard()
    check_c_abi_symbols()
    check_viewmodel_nonisolated_statics()
    print("ios-static OK (SWIFT_VERSION, SecureEnclave #else guard, C-ABI symbols, @MainActor nonisolated statics)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
