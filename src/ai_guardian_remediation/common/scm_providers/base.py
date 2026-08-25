from abc import ABC, abstractmethod


class SCMProvider(ABC):
    @abstractmethod
    def create_pull_request(self, **kwargs) -> str:
        pass


def get_git_provider(provider_type, repo_url, clone_path, token):
    
    # github, bitbucket, azure provider selection
    if provider_type == "github":
        from ai_guardian_remediation.common.scm_providers.github import GithubProvider
        return GithubProvider(repo_url, clone_path, token)
    elif provider_type == "bitbucket":
        from ai_guardian_remediation.common.scm_providers.bitbucket import BitbucketProvider
        return BitbucketProvider(repo_url, clone_path, token)
    elif provider_type == "azure":
        from ai_guardian_remediation.common.scm_providers.azure_devops import AzureDevOpsProvider
        return AzureDevOpsProvider(repo_url, clone_path, token)
    else:
        raise ValueError(f"Unsupported provider: {provider_type}")
