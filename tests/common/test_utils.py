"""Unit tests for ai_guardian_remediation.common.utils"""
import pytest
from ai_guardian_remediation.common.utils import (
    get_repo_name_from_url,
    get_clone_directory_name,
    calculate_sha256_of_string,
    sanitize_github_url,
    detect_provider,
    generate_repo_url,
    create_branch_name_for_cve_remediation,
    create_branch_name_for_sast_remediation,
    sanitize_for_branch_name,
    sanitize_rule_id,
    resolve_repo_url
)


# ── get_repo_name_from_url ────────────────────────────────────────────────────

class TestGetRepoNameFromUrl:
    def test_standard_github_url(self):
        assert get_repo_name_from_url("https://github.com/org/my-repo") == "my-repo"

    def test_url_with_dot_git_suffix(self):
        assert get_repo_name_from_url("https://github.com/org/my-repo.git") == "my-repo"

    def test_url_with_trailing_slash(self):
        # urlparse strips trailing slash from path before split
        assert get_repo_name_from_url("https://github.com/org/my-repo/") == "my-repo"

    def test_url_with_subdirectory(self):
        # last path segment is returned
        assert get_repo_name_from_url("https://github.com/org/repo/tree/main") == "main"

    def test_simple_repo_name(self):
        assert get_repo_name_from_url("https://github.com/user/awesome-project.git") == "awesome-project"


# ── calculate_sha256_of_string ────────────────────────────────────────────────

class TestCalculateSha256:
    def test_deterministic(self):
        h1 = calculate_sha256_of_string("hello")
        h2 = calculate_sha256_of_string("hello")
        assert h1 == h2

    def test_different_inputs_differ(self):
        assert calculate_sha256_of_string("hello") != calculate_sha256_of_string("world")

    def test_known_hash(self):
        # SHA-256 of "abc" is well-known
        expected = "ba7816bf8f01cfea414140de5dae2ec73b00361bbef0469f490f4289e4b20b85"
        # Actually the known SHA256 of "abc" in hex:
        import hashlib
        expected = hashlib.sha256(b"abc").hexdigest()
        assert calculate_sha256_of_string("abc") == expected

    def test_returns_hex_string(self):
        result = calculate_sha256_of_string("test")
        assert isinstance(result, str)
        assert len(result) == 64
        assert all(c in "0123456789abcdef" for c in result)


# ── get_clone_directory_name ──────────────────────────────────────────────────

class TestGetCloneDirectoryName:
    def test_includes_repo_name(self):
        name = get_clone_directory_name("https://github.com/org/myrepo")
        assert name.startswith("myrepo-")

    def test_deterministic(self):
        n1 = get_clone_directory_name("https://github.com/org/repo", "main", "rule1")
        n2 = get_clone_directory_name("https://github.com/org/repo", "main", "rule1")
        assert n1 == n2

    def test_different_args_produce_different_names(self):
        n1 = get_clone_directory_name("https://github.com/org/repo", "main")
        n2 = get_clone_directory_name("https://github.com/org/repo", "dev")
        assert n1 != n2

    def test_none_args_handled(self):
        # Should not raise; None args become empty strings in path
        name = get_clone_directory_name("https://github.com/org/repo", None, "rule")
        assert name.startswith("repo-")

    def test_format_is_name_dash_hash(self):
        name = get_clone_directory_name("https://github.com/org/myrepo.git", "main")
        parts = name.split("-", 1)
        assert parts[0] == "myrepo"
        assert len(parts[1]) == 64  # SHA256 hex


# ── sanitize_github_url ───────────────────────────────────────────────────────

class TestSanitizeGithubUrl:
    def test_adds_git_suffix(self):
        result = sanitize_github_url("https://github.com/org/repo")
        assert result == "https://github.com/org/repo.git"

    def test_keeps_existing_git_suffix(self):
        result = sanitize_github_url("https://github.com/org/repo.git")
        assert result == "https://github.com/org/repo.git"

    def test_invalid_url_returns_none(self):
        assert sanitize_github_url("https://gitlab.com/org/repo") is None
        assert sanitize_github_url("not-a-url") is None
        assert sanitize_github_url("https://github.com/org/repo/extra") is None

    def test_github_url_without_org_returns_none(self):
        assert sanitize_github_url("https://github.com/repo") is None


# ── detect_provider ───────────────────────────────────────────────────────────

class TestDetectProvider:
    def test_github_detected(self):
        assert detect_provider("https://github.com/org/repo") == "github"

    def test_github_case_insensitive(self):
        assert detect_provider("https://GITHUB.COM/org/repo") == "github"

    def test_bitbucket_detected(self):
        assert detect_provider("https://bitbucket.org/org/repo") == "bitbucket"

    def test_azure_detected(self):
        assert detect_provider("https://dev.azure.com/org/proj/_git/repo") == "azure"

    def test_azure_visualstudio_detected(self):
        assert detect_provider("https://org.visualstudio.com/proj/_git/repo") == "azure"

    def test_unknown_provider(self):
        assert detect_provider("https://example.com/org/repo") == "unknown"

    def test_gitlab_is_unknown(self):
        assert detect_provider("https://gitlab.com/org/repo") == "unknown"


# ── generate_repo_url ─────────────────────────────────────────────────────────

class TestGenerateRepoUrl:
    def test_github_url(self):
        url = generate_repo_url("github", "myorg", "myrepo")
        assert url == "https://github.com/myorg/myrepo"

    def test_github_case_insensitive(self):
        url = generate_repo_url("GitHub", "org", "repo")
        assert url == "https://github.com/org/repo"

    def test_bitbucket_url(self):
        url = generate_repo_url("bitbucket", "org", "repo")
        assert url == "https://bitbucket.org/org/repo"

    def test_azure_url(self):
        url = generate_repo_url("azure", "myorg", "myrepo", project="myproj")
        assert url == "https://dev.azure.com/myorg/myproj/_git/myrepo"

    def test_azure_url_encodes_spaces(self):
        url = generate_repo_url("azure", "my org", "docker-swarm", project="az scan")
        assert url == "https://dev.azure.com/my%20org/az%20scan/_git/docker-swarm"
        assert " " not in url

    def test_azure_requires_project(self):
        with pytest.raises(ValueError, match="project"):
            generate_repo_url("azure", "org", "repo")

    def test_unsupported_platform_raises(self):
        with pytest.raises(ValueError, match="Unsupported platform"):
            generate_repo_url("gitlab", "org", "repo")


# ── sanitize_for_branch_name ──────────────────────────────────────────────────

class TestSanitizeForBranchName:
    def test_alphanumeric_unchanged(self):
        assert sanitize_for_branch_name("abc123") == "abc123"

    def test_hyphens_unchanged(self):
        assert sanitize_for_branch_name("my-branch") == "my-branch"

    def test_underscores_unchanged(self):
        assert sanitize_for_branch_name("my_branch") == "my_branch"

    def test_dots_replaced(self):
        assert sanitize_for_branch_name("a.b.c") == "a-b-c"

    def test_slashes_replaced(self):
        assert sanitize_for_branch_name("org/repo") == "org-repo"

    def test_spaces_replaced(self):
        assert sanitize_for_branch_name("my rule") == "my-rule"

    def test_special_chars_replaced(self):
        result = sanitize_for_branch_name("rule@1.0:fix!")
        assert all(c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in result)


# ── sanitize_rule_id ──────────────────────────────────────────────────────────

class TestSanitizeRuleId:
    def test_adds_semgrep_prefix(self):
        result = sanitize_rule_id("my-rule")
        assert result.startswith("semgrep-")

    def test_lowercase(self):
        result = sanitize_rule_id("MY_RULE")
        assert result == result.lower()

    def test_max_length_respected(self):
        long_rule = "a" * 100
        result = sanitize_rule_id(long_rule, max_length=50)
        assert len(result) <= 50

    def test_custom_prefix(self):
        result = sanitize_rule_id("my-rule", prefix="custom-")
        assert result.startswith("custom-")

    def test_punctuation_removed(self):
        result = sanitize_rule_id("rule.with.dots")
        # dots are punctuation, should be removed or become hyphens
        assert "." not in result

    def test_underscores_become_hyphens(self):
        result = sanitize_rule_id("rule_with_underscores")
        assert "_" not in result
        assert "semgrep-rule-with-underscores" == result


# ── create_branch_name_for_cve_remediation ────────────────────────────────────

class TestCreateBranchNameForCveRemediation:
    def test_starts_with_fix(self):
        name = create_branch_name_for_cve_remediation("CVE-2021-1234", "requests")
        assert name.startswith("fix/")

    def test_contains_cve_and_package(self):
        name = create_branch_name_for_cve_remediation("CVE-2021-1234", "requests")
        assert "CVE-2021-1234" in name or "cve-2021-1234" in name.lower()
        assert "requests" in name

    def test_random_suffix_appended(self):
        n1 = create_branch_name_for_cve_remediation("CVE-2021-1234", "requests")
        n2 = create_branch_name_for_cve_remediation("CVE-2021-1234", "requests")
        # With random suffix, names should differ (probability of collision is ~1/62^10)
        assert n1 != n2

    def test_no_invalid_branch_chars(self):
        name = create_branch_name_for_cve_remediation("CVE-2021-1234", "some.package")
        # Branch names should not contain dots (they get sanitized to hyphens)
        assert "some.package" not in name


# ── create_branch_name_for_sast_remediation ───────────────────────────────────

class TestCreateBranchNameForSastRemediation:
    def test_starts_with_fix(self):
        name = create_branch_name_for_sast_remediation("python.sql-injection", 42)
        assert name.startswith("fix/")

    def test_contains_line_number(self):
        name = create_branch_name_for_sast_remediation("some-rule", 99)
        assert "99" in name

    def test_rule_has_semgrep_prefix(self):
        name = create_branch_name_for_sast_remediation("sql-injection", 10)
        assert "semgrep" in name

    def test_random_suffix_makes_unique(self):
        n1 = create_branch_name_for_sast_remediation("rule", 1)
        n2 = create_branch_name_for_sast_remediation("rule", 1)
        assert n1 != n2

    def test_format_is_fix_slash_rule_dash_line_dash_random(self):
        name = create_branch_name_for_sast_remediation("xss", 5)
        assert name.startswith("fix/semgrep-")
        parts = name.split("-")
        # Should have at least: fix/semgrep, xss, 5, <random>
        assert len(parts) >= 3


# ------ tests for resolve_repo_url() function ---------------


class TestResolveRepoUrl:
    def test_github_uses_organization(self):
        assert resolve_repo_url("github", "org", "repo") == "https://github.com/org/repo"

    def test_azure_swaps_org_and_project(self):
        # `organization` is really the Azure project; azure_organization is the org
        url = resolve_repo_url("azure", "myproj", "myrepo", azure_organization="myorg")
        assert url == "https://dev.azure.com/myorg/myproj/_git/myrepo"

    def test_azure_org_with_space_is_encoded(self):
        url = resolve_repo_url("azure", "az-scan", "docker-swarm", azure_organization="my org")
        assert url == "https://dev.azure.com/my%20org/az-scan/_git/docker-swarm"

    def test_azure_requires_azure_organization(self):
        with pytest.raises(ValueError, match="azure_organization"):
            resolve_repo_url("azure", "myproj", "myrepo")