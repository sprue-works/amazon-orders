"""Reusable offline HTML sanitization library for owner-provided Amazon pages."""

from .sanitizer import (
    AuditFinding,
    BatchSanitizationResult,
    SanitizationAuditError,
    SanitizationContext,
    SanitizationError,
    SanitizedDocument,
    SanitizedFileResult,
    SanitizeOptions,
    UnsafeOutputPathError,
    audit_sanitized_html,
    is_path_inside_git_repo,
    sanitize_files,
    sanitize_html,
)

__all__ = [
    "AuditFinding",
    "BatchSanitizationResult",
    "SanitizationAuditError",
    "SanitizationContext",
    "SanitizationError",
    "SanitizedDocument",
    "SanitizedFileResult",
    "SanitizeOptions",
    "UnsafeOutputPathError",
    "audit_sanitized_html",
    "is_path_inside_git_repo",
    "sanitize_files",
    "sanitize_html",
]
