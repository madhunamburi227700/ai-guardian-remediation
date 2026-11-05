from urllib.parse import urlparse, quote
import re
import hashlib
import random
import string


def get_clone_directory_name(repo_url: str, *args):
    repo_name = get_repo_name_from_url(repo_url)
    path = "-".join([repo_url] + list(arg if arg is not None else "" for arg in args))
    return f"{repo_name}-{calculate_sha256_of_string(path)}"


def get_repo_name_from_url(url: str) -> str:
    parsed_url = urlparse(url)
    repo_name = parsed_url.path.strip("/").split("/")[-1]

    # Remove ".git" from the repo name if present
    if repo_name.endswith(".git"):
        repo_name = repo_name[:-4]

    return repo_name


def calculate_sha256_of_string(input_string: str) -> str:
    sha256_hash = hashlib.sha256()
    sha256_hash.update(input_string.encode("utf-8"))
    return sha256_hash.hexdigest()


def sanitize_github_url(url: str) -> str | None:
    """
    Sanitize a GitHub URL.
    - Ensures it ends with `.git`
    - Returns None if not a valid GitHub repository URL

    Args:
        url (str): The input URL

    Returns:
        str | None: Sanitized URL or None if invalid
    """
    pattern = r"^https://github\.com/[^/]+/[^/]+(?:\.git)?$"

    if not re.match(pattern, url):
        return None

    if not url.endswith(".git"):
        return url + ".git"

    return url


def detect_provider(remote_url):
    url = remote_url.lower()

    if "github.com" in url:
        return "github"
    elif "bitbucket.org" in url:
        return "bitbucket"
    elif "dev.azure.com" in url or "visualstudio.com" in url:
        return "azure"
    else:
        return "unknown"


def build_azure_repo_url(organization: str, project: str, repository: str) -> str:
    """
    Build the Azure DevOps repo URL: https://dev.azure.com/{org}/{project}/_git/{repo}.

    Expects plain, *decoded* names (e.g. "My Org"). Each segment is
    percent-encoded here, so passing an already-encoded value ("My%20Org")
    would double-encode it. Names may contain spaces and other special characters;
    unencoded they make git reject the URL ("repository could not be cloned").
    """
    org, proj, repo = (quote(v.strip(), safe="") for v in (organization, project, repository))
    return f"https://dev.azure.com/{org}/{proj}/_git/{repo}"


def generate_repo_url(platform: str, organization: str, repository: str, project: str = None) -> str:
    platform = platform.lower()
    if platform == "github":
        return f"https://github.com/{organization}/{repository}"
    elif platform == "bitbucket":
        return f"https://bitbucket.org/{organization}/{repository}"
    elif platform == "azure":
        if not project:
            raise ValueError("Azure DevOps requires a 'project' in addition to organization/repository")
        return build_azure_repo_url(organization, project, repository)
    else:
        raise ValueError(f"Unsupported platform: {platform}")

def resolve_repo_url(platform: str, organization: str, repository: str, azure_organization: str | None = None) -> str:
    """
    Build the SCM repo URL, correcting the Azure DevOps org/project mismatch.

    - azure: `azure_organization` is the real Azure DevOps organization;
      the generic `organization` field is actually the Azure DevOps project.
    - github/bitbucket: `organization` is used as-is, no project involved.
    """
    if platform.lower() == "azure":
        if not azure_organization:
            raise ValueError("Azure platform requires 'azure_organization'")
        return generate_repo_url(platform, azure_organization, repository, organization)
    return generate_repo_url(platform, organization, repository)


# CVE utils
def create_branch_name_for_cve_remediation(cve_id, package):
    characters = string.ascii_letters + string.digits
    random_string = "".join(random.choice(characters) for _ in range(10))
    cve_id = sanitize_for_branch_name(cve_id)
    package = sanitize_for_branch_name(package)
    branch_name = f"fix/{cve_id}-{package}-{random_string}"
    return branch_name


# CBOM utils
def create_branch_name_for_cbom_remediation(asset_name, line_no):
    characters = string.ascii_letters + string.digits
    random_string = "".join(random.choice(characters) for _ in range(10))
    asset_name = sanitize_for_branch_name(asset_name)
    branch_name = f"fix/crypto-{asset_name}-{line_no}-{random_string}"
    return branch_name


# SAST utils
def create_branch_name_for_sast_remediation(rule_id, line_no):
    characters = string.ascii_letters + string.digits
    random_string = "".join(random.choice(characters) for _ in range(10))
    rule_id = sanitize_rule_id(rule_id)
    rule_id = sanitize_for_branch_name(rule_id)
    branch_name = f"fix/{rule_id}-{line_no}-{random_string}"
    return branch_name


def sanitize_for_branch_name(name):
    return re.sub(r"[^a-zA-Z0-9_\-]", "-", name)


def sanitize_rule_id(rule_id, prefix="semgrep-", max_length=50):
    slug = rule_id.lower()
    slug = re.sub(r"[^\w\s-]", "", slug)  # Remove punctuation
    slug = re.sub(r"[\s_]+", "-", slug)  # Replace spaces/underscores with hyphen
    slug = slug.strip("-")  # Remove leading/trailing hyphens

    max_slug_length = max_length - len(prefix)
    truncated_slug = slug[:max_slug_length]

    return f"{prefix}{truncated_slug}"
