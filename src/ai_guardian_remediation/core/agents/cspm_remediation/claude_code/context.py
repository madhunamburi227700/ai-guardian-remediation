CONTEXT = {
    "cloudtrail_disabled_trails": [
        {
            "id": "cloudtrail_disabled_trails_v001",
            "context": "The trail was disabled accidentally or for testing and needs to be re-enabled immediately (e.g., production environment, compliance requirement)."
        },
        {
            "id": "cloudtrail_disabled_trails_v002",
            "context": "The trail was disabled due to cost concerns but logging is still required (e.g., need to optimize storage costs)."
        },
        {
            "id": "cloudtrail_disabled_trails_v003",
            "context": "The trail is no longer needed and should be replaced with a new multi-region trail (e.g., outdated configuration, needs organization trail).The trail is no longer needed and should be replaced with a new multi-region trail (e.g., outdated configuration, needs organization trail)."
        },
        {
            "id": "cloudtrail_disabled_trails_v004",
            "context": "The disabled trail needs investigation before re-enabling (e.g., unknown reason for disabling, potential security concern)."
        }
    ],
    "cloudtrail_global_service_logging_disabled": [
        {
            "id": "cloudtrail_global_service_logging_disabled_v001",
            "context": "The trail is regional but should capture global service events (e.g., IAM, STS, CloudFront) for security auditing."
        },
        {
            "id": "cloudtrail_global_service_logging_disabled_v002",
            "context": "The trail needs to be converted to multi-region with global service logging (e.g., single region trail that should cover all regions)."
        },
        {
            "id": "cloudtrail_global_service_logging_disabled_v003",
            "context": "No existing trail meets requirements - need new organization-wide trail (e.g., AWS Organizations setup, centralized logging)."
        },
        {
            "id": "cloudtrail_global_service_logging_disabled_v004",
            "context": "Trail exists but global services disabled - create monitoring for IAM/STS events."
        }
    ],
    "ec2_instance_with_public_ip": [
        {
            "id": "ec2_instance_with_public_ip_v001",
            "context": "The instance does not need direct internet access (e.g., private app servers, databases, internal tools)."
        },
        {
            "id": "ec2_instance_with_public_ip_v002",
            "context": "The subnet itself is public and you want stronger network isolation."
        },
        {
            "id": "ec2_instance_with_public_ip_v003",
            "context": "The instance must be publicly reachable (e.g., bastion host, public-facing service)."
        },
        {
            "id": "ec2_instance_with_public_ip_v004",
            "context": "The instance is a backend service."
        }
    ],
    "ec2_ami_public": [
        {
            "id": "ec2_ami_public_v001",
            "context": "The AMI contains proprietary software or configurations that should only be used within your organization (e.g., custom applications, internal tools, company-specific configurations)."
        },
        {
            "id": "ec2_ami_public_v002",
            "context": "You need to share the AMI with trusted partner organizations, subsidiaries, or client accounts (e.g., SaaS provider sharing with enterprise customers, parent company sharing with subsidiaries)."
        },
        {
            "id": "ec2_ami_public_v003",
            "context": "You operate a multi-account AWS Organization with development, staging, and production accounts, and need to share AMIs across all your organizational accounts (e.g., standardized base images for compliance)."
        },
        {
            "id": "ec2_ami_public_v004",
            "context": "The AMI was accidentally made public or has been public for an extended period, and you're concerned it may have been copied by external parties. You need to ensure complete control by creating a fresh private AMI (e.g., security incident response, leaked credentials)."
        }
    ],
    "ec2_ebs_snapshot_not_encrypted": [
        {
            "id": "ec2_ebs_snapshot_not_encrypted_v001",
            "context": "The snapshot contains critical data backups or is used for disaster recovery, and you need to maintain the snapshot while ensuring encryption compliance (e.g., production database backups, application data archives)"
        },
        {
            "id": "ec2_ebs_snapshot_not_encrypted_v002",
            "context": "You want to establish an organization-wide policy to prevent future unencrypted snapshots across all regions and accounts (e.g., compliance requirement, security baseline for the entire organization)."
        },
        {
            "id": "ec2_ebs_snapshot_not_encrypted_v003",
            "context": "You need automated, centralized backup management with built-in encryption for multiple resources across accounts (e.g., enterprise backup strategy, compliance-driven backup requirements, disaster recovery planning)."
        },
        {
            "id": "ec2_ebs_snapshot_not_encrypted_v004",
            "context": "The snapshot is obsolete, contains no critical data, or was created for temporary testing purposes and is no longer needed (e.g., development snapshots, abandoned projects, test data)."
        }
    ],
    "ec2_ebs_volume_not_encrypted": [
        {
            "id": "ec2_ebs_volume_not_encrypted_v001",
            "context": "The volume is attached to a production instance with critical data that must be preserved with minimal data loss (e.g., production databases, application servers, stateful workloads)."
        },
        {
            "id": "ec2_ebs_volume_not_encrypted_v002",
            "context": "You need to enforce encryption for all future EBS volumes and snapshots across the organization to meet compliance requirements (e.g., HIPAA, PCI DSS, organizational security policy)."
        },
        {
            "id": "ec2_ebs_volume_not_encrypted_v003",
            "context": "The instance is in a dev/test environment where downtime is acceptable and the instance can be easily recreated from AMI or Infrastructure as Code (e.g., development environments, testing instances, ephemeral workloads)."
        },
        {
            "id": "ec2_ebs_volume_not_encrypted_v004",
            "context": "The volume is very large (multi-TB) or contains a live database where minimal downtime is critical and you need online data migration (e.g., large production databases, file servers with TB of data)."
        }
    ],
    "ec2_security_group_opens_all_ports_to_all": [
        {
            "id": "ec2_security_group_opens_all_ports_to_all_v001",
            "context": "You know exactly which ports and protocols your application needs and can define specific ingress rules (e.g., web server needing only HTTP/HTTPS, API server with specific ports)."
        },
        {
            "id": "ec2_security_group_opens_all_ports_to_all_v002",
            "context": "The existing security group has accumulated many legacy rules and you want a clean slate with properly defined rules from the start (e.g., cleanup of old security groups, migration to new standards)."
        },
        {
            "id": "ec2_security_group_opens_all_ports_to_all_v003",
            "context": "You need enterprise-grade network protection with IDS/IPS capabilities, deep packet inspection, and centralized rule management for multiple VPCs (e.g., large enterprise deployments, advanced threat protection, regulated industries)."
        },
        {
            "id": "ec2_security_group_opens_all_ports_to_all_v004",
            "context": "Your application is web-based and doesn't need direct internet access to instances - all traffic should flow through a load balancer (e.g., web applications, microservices, containerized apps)."
        }
    ],
    "Security Group Opens RDP Port to All": [
        {
            "id": "Security Group Opens RDP Port to All_v001",
            "context": "You need RDP access from known fixed IP addresses such as office networks or admin workstations (e.g., small team with static office IPs, specific admin access points)."
        },
        {
            "id": "Security Group Opens RDP Port to All_v002",
            "context": "You want the most secure approach with no RDP port exposure, full session logging, and no need for bastion hosts or VPN (e.g., security-first organizations, zero-trust architecture, compliance requirements for session logging)."
        },
        {
            "id": "Security Group Opens RDP Port to All_v003",
            "context": "You have multiple Windows instances and want a single hardened jump host for RDP access with centralized access control (e.g., traditional enterprise setups, regulated environments requiring jump boxes)."
        },
        {
            "id": "Security Group Opens RDP Port to All_v004",
            "context": "You have remote workforce needing secure RDP access from various locations without static IPs (e.g., distributed teams, work-from-home scenarios, contractors)."
        }
    ],
    "Security Group Opens SSH Port to All": [
        {
            "id": "Security Group Opens SSH Port to All_v001",
            "context": "You need SSH access from known fixed IP addresses such as office networks, data centers, or specific admin workstations (e.g., small operations team with static office IPs)."
        },
        {
            "id": "Security Group Opens SSH Port to All_v002",
            "context": "You want the most secure approach with zero SSH port exposure, complete session logging, and no need for SSH keys, bastion hosts, or VPNs (e.g., zero-trust security model, strict compliance requirements, eliminating SSH key management)."
        },
        {
            "id": "Security Group Opens SSH Port to All_v003",
            "context": "You manage multiple Linux instances and need a single hardened entry point with centralized access control and audit logging (e.g., traditional enterprise Linux environments, regulated industries requiring jump hosts)."
        },
        {
            "id": "Security Group Opens SSH Port to All_v004",
            "context": "You need temporary SSH access without managing SSH keys or infrastructure, ideal for occasional admin access (e.g., temporary access for contractors, eliminating SSH key distribution, time-limited access)."
        }
    ],
    "elb_load_balancer_allowing_cleartext_http": [
        {
            "id": "elb_load_balancer_allowing_cleartext_http_v001",
            "context": "The Classic Load Balancer serves public traffic but uses HTTP instead of HTTPS (e.g., web application, API gateway, public website)."
        },
        {
            "id": "elb_load_balancer_allowing_cleartext_http_v002",
            "context": "The load balancer has both HTTP and HTTPS listeners but you want to enforce HTTPS only (e.g., redirect HTTP to HTTPS)."
        },
        {
            "id": "elb_load_balancer_allowing_cleartext_http_v003",
            "context": "The load balancer is internal and doesn't need public HTTPS but should encrypt traffic between LB and instances."
        },
        {
            "id": "elb_load_balancer_allowing_cleartext_http_v004",
            "context": "The application cannot support HTTPS yet but you need to plan migration (e.g., legacy application, no SSL support in app)."
        }
    ],
    "elbv2_load_balancer_allowing_cleartext_http": [
        {
            "id": "elbv2_load_balancer_allowing_cleartext_http_v001",
            "context": "The Application/Network Load Balancer serves public traffic but uses HTTP instead of HTTPS (e.g., web application, API, microservices)."
        },
        {
            "id": "elbv2_load_balancer_allowing_cleartext_http_v002",
            "context": "Redirect HTTP to HTTPS"
        },
        {
            "id": "elbv2_load_balancer_allowing_cleartext_http_v003",
            "context": "1. Request SSL certificate\n 2. Create HTTPS listener (port 443)\n 3. Configure SSL policy (TLS 1.2+)\n 4. Redirect HTTP to HTTPS\n 5. Test endpoints"
        },
        {
            "id": "elbv2_load_balancer_allowing_cleartext_http_v004",
            "context": ""
        }
    ],
    "elbv2_drop_invalid_header_fields_disabled": [
        {
            "id": "elbv2_drop_invalid_header_fields_disabled_v001",
            "context": "Drop invalid header fields is disabled - ALB is vulnerable to HTTP desync and header injection attacks."
        },
        {
            "id": "elbv2_drop_invalid_header_fields_disabled_v002",
            "context": "Enable with WAF rules for additional protection"
        },
        {
            "id": "elbv2_drop_invalid_header_fields_disabled_v003",
            "context": "Create CloudWatch alarms for suspicious traffic"
        },
        {
            "id": "elbv2_drop_invalid_header_fields_disabled_v004",
            "context": "Implement request validation at application level"
        }
    ],
    "iam-user-no-mfa": [
        {
            "id": "iam-user-no-mfa_v001",
            "context": "Individual IAM users with console access who need MFA enabled (e.g., developers, administrators, power users with AWS console access)."
        },
        {
            "id": "iam-user-no-mfa_v002",
            "context": "Multiple users in the organization need MFA enforcement through IAM policy (e.g., enterprise-wide security requirement)."
        },
        {
            "id": "iam-user-no-mfa_v003",
            "context": "Users are accessing AWS programmatically only (no console access) and need MFA for API calls."
        },
        {
            "id": "iam-user-no-mfa_v004",
            "context": "Service accounts or automation users that cannot have MFA but need to be identified and excepted."
        }
    ],
    "iam-root-account-no-hardware-mfa": [
        {
            "id": "iam-root-account-no-hardware-mfa_v001",
            "context": "Root account is only used for break-glass emergency access scenarios (recommended best practice)."
        },
        {
            "id": "iam-root-account-no-hardware-mfa_v002",
            "context": "Root account is actively used for daily operations (anti-pattern - needs migration)."
        },
        {
            "id": "iam-root-account-no-hardware-mfa_v003",
            "context": "Organization uses AWS Organizations with multiple accounts and needs centralized monitoring."
        },
        {
            "id": "iam-root-account-no-hardware-mfa_v004",
            "context": "Compliance requirement to use hardware MFA specifically (not virtual MFA)."
        }
    ],
    "iam-root-account-used-recently": [
        {
            "id": "iam-root-account-used-recently_v001",
            "context": "Root account used within last 24 hours"
        },
        {
            "id": "iam-root-account-used-recently_v002",
            "context": "# 1. Check CloudTrail for root activity\n aws cloudtrail lookup-events \\\n  --lookup-attributes AttributeKey=Username,AttributeValue=root \\\n  --max-results 50\n \n # 2. Review credential report\n aws iam generate-credential-report\n aws iam get-credential-report --output text | base64 -d | grep '<root_account>'\n \n # 3. If unauthorized, rotate root password immediately:\n # - Login as root\n # - Change password\n # - Verify MFA is enabled\n # - Check for access keys (should be none)\n \n # 4. Document legitimate usage if applicable"
        },
        {
            "id": "iam-root-account-used-recently_v003",
            "context": "Avoid root account usage"
        },
        {
            "id": "iam-root-account-used-recently_v004",
            "context": "Implement root account monitoring"
        }
    ],
    "iam-cross-account-assume-role-lacks-external-id-mfa": [
        {
            "id": "iam-cross-account-assume-role-lacks-external-id-mfa_v001",
            "context": "Cross-account role should have ExternalId and MFA"
        },
        {
            "id": "iam-cross-account-assume-role-lacks-external-id-mfa_v002",
            "context": "# 1. Get current trust policy\n aws iam get-role --role-name CA-ROL-Spinnaker-Managed-role\n \n # 2. Update trust policy with ExternalId\n aws iam update-assume-role-policy \\\n  --role-name CA-ROL-Spinnaker-Managed-role \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Principal\": {\"AWS\": \"arn:aws:iam::123456789012:root\"},\n  \"Action\": \"sts:AssumeRole\",\n  \"Condition\": {\n  \"StringEquals\": {\"sts:ExternalId\": \"unique-external-id-here\"}\n  }\n  }]\n  }'"
        },
        {
            "id": "iam-cross-account-assume-role-lacks-external-id-mfa_v003",
            "context": "Role needs maximum security for sensitive access"
        },
        {
            "id": "iam-cross-account-assume-role-lacks-external-id-mfa_v004",
            "context": "Use AWS Organizations for internal access"
        }
    ],
    "iam-inline-policy-allows-passrole-all-resources": [
        {
            "id": "iam-inline-policy-allows-passrole-all-resources_v001",
            "context": "Inline policy allows iam:PassRole on *"
        },
        {
            "id": "iam-inline-policy-allows-passrole-all-resources_v002",
            "context": "# 1. Get current inline policy\n aws iam get-role-policy \\\n  --role-name SpinnakerBakeRole \\\n  --policy-name inline-policy-name\n \n # 2. Update with restricted PassRole\n aws iam put-role-policy \\\n  --role-name SpinnakerBakeRole \\\n  --policy-name inline-policy-name \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Action\": \"iam:PassRole\",\n  \"Resource\": [\n  \"arn:aws:iam::*:role/specific-role-name\",\n  \"arn:aws:iam::*:role/another-specific-role\"\n  ]\n  }]\n  }'"
        },
        {
            "id": "iam-inline-policy-allows-passrole-all-resources_v003",
            "context": "Need centralized policy management"
        },
        {
            "id": "iam-inline-policy-allows-passrole-all-resources_v004",
            "context": "Use permission boundary"
        }
    ],
    "iam-managed-policy-allows-notaction": [
        {
            "id": "iam-managed-policy-allows-notaction_v001",
            "context": "Managed policy uses NotAction"
        },
        {
            "id": "iam-managed-policy-allows-notaction_v002",
            "context": "# 1. Get current policy version\n aws iam get-policy-version \\\n  --policy-arn arn:aws:iam::aws:policy/PowerUserAccess \\\n  --version-id v1\n \n # For customer-managed policy, create new version\n aws iam create-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/custom-policy \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Action\": [\n  \"ec2:*\",\n  \"s3:*\",\n  \"lambda:*\"\n  ],\n  \"Resource\": \"*\"\n  }]\n  }' \\\n  --set-as-default"
        },
        {
            "id": "iam-managed-policy-allows-notaction_v003",
            "context": "Break down broad access into specific services"
        },
        {
            "id": "iam-managed-policy-allows-notaction_v004",
            "context": "Use AWS managed policies with least privilege"
        }
    ],
    "iam-managed-policy-allows-all-actions": [
        {
            "id": "iam-managed-policy-allows-all-actions_v001",
            "context": "Policy allows Action:* Resource:*"
        },
        {
            "id": "iam-managed-policy-allows-all-actions_v002",
            "context": "# 1. Identify who/what uses this policy\n aws iam list-entities-for-policy \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/super-admin\n \n # 2. Analyze actual usage with Access Advisor\n aws iam generate-service-last-accessed-details \\\n  --arn arn:aws:iam::ACCOUNT:policy/super-admin\n \n # 3. Create restricted policy version\n aws iam create-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/super-admin \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Action\": [\n  \"ec2:*\",\n  \"s3:*\"\n  ],\n  \"Resource\": \"*\"\n  }]\n  }' \\\n  --set-as-default\n \n # 4. Monitor for denied actions\n # Check CloudTrail for AccessDenied errors"
        },
        {
            "id": "iam-managed-policy-allows-all-actions_v003",
            "context": "For AWS managed policy, use proper alternatives"
        },
        {
            "id": "iam-managed-policy-allows-all-actions_v004",
            "context": "Use AWS IAM Access Analyzer"
        }
    ],
    "iam-managed-policy-allows-passrole-all-resources": [
        {
            "id": "iam-managed-policy-allows-passrole-all-resources_v001",
            "context": "Managed policy allows iam:PassRole on *"
        },
        {
            "id": "iam-managed-policy-allows-passrole-all-resources_v002",
            "context": "# 1. Get policy document\n aws iam get-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/ec2-access \\\n  --version-id v1\n \n # 2. Create new version with restrictions\n aws iam create-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/ec2-access \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Action\": \"iam:PassRole\",\n  \"Resource\": [\n  \"arn:aws:iam::ACCOUNT:role/EC2-*\",\n  \"arn:aws:iam::ACCOUNT:role/Lambda-*\"\n  ],\n  \"Condition\": {\n  \"StringEquals\": {\n  \"iam:PassedToService\": [\n  \"ec2.amazonaws.com\",\n  \"lambda.amazonaws.com\"\n  ]\n  }\n  }\n  }]\n  }' \\\n  --set-as-default"
        },
        {
            "id": "iam-managed-policy-allows-passrole-all-resources_v003",
            "context": "Use tagging for access control"
        },
        {
            "id": "iam-managed-policy-allows-passrole-all-resources_v004",
            "context": "For AWS managed policies, replace with custom"
        }
    ],
    "iam-managed-policy-allows-assumerole-all-resources": [
        {
            "id": "iam-managed-policy-allows-assumerole-all-resources_v001",
            "context": "Managed policy allows sts:AssumeRole on *"
        },
        {
            "id": "iam-managed-policy-allows-assumerole-all-resources_v002",
            "context": "# 1. Get current policy\n aws iam get-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/ec2-access \\\n  --version-id v1\n \n # 2. Create restricted version\n aws iam create-policy-version \\\n  --policy-arn arn:aws:iam::ACCOUNT:policy/ec2-access \\\n  --policy-document '{\n  \"Version\": \"2012-10-17\",\n  \"Statement\": [{\n  \"Effect\": \"Allow\",\n  \"Action\": \"sts:AssumeRole\",\n  \"Resource\": [\n  \"arn:aws:iam::ACCOUNT:role/app-*\",\n  \"arn:aws:iam::123456789012:role/cross-account-role\"\n  ]\n  }]\n  }' \\\n  --set-as-default"
        },
        {
            "id": "iam-managed-policy-allows-assumerole-all-resources_v003",
            "context": "Require MFA and source IP restrictions"
        },
        {
            "id": "iam-managed-policy-allows-assumerole-all-resources_v004",
            "context": "Use permission boundaries"
        }
    ],
    "iam-password-max-age-too-long": [
        {
            "id": "iam-password-max-age-too-long_v001",
            "context": "Password max age > 90 days"
        },
        {
            "id": "iam-password-max-age-too-long_v002",
            "context": "# Update account password policy\n aws iam update-account-password-policy \\\n  --max-password-age 90 \\\n  --password-reuse-prevention 24 \\\n  --require-uppercase-characters \\\n  --require-lowercase-characters \\\n  --require-numbers \\\n  --require-symbols \\\n  --minimum-password-length 14 \\\n  --allow-users-to-change-password"
        },
        {
            "id": "iam-password-max-age-too-long_v003",
            "context": "More frequent rotation for compliance"
        },
        {
            "id": "iam-password-max-age-too-long_v004",
            "context": "Enable password expiration with user notification"
        }
    ],
    "iam-password-minimum-length-too-short": [
        {
            "id": "iam-password-minimum-length-too-short_v001",
            "context": "Minimum password length < 14"
        },
        {
            "id": "iam-password-minimum-length-too-short_v002",
            "context": "# Update password policy\n aws iam update-account-password-policy \\\n  --minimum-password-length 14 \\\n  --require-uppercase-characters \\\n  --require-lowercase-characters \\\n  --require-numbers \\\n  --require-symbols \\\n  --allow-users-to-change-password"
        },
        {
            "id": "iam-password-minimum-length-too-short_v003",
            "context": "Enhanced security for sensitive environments"
        },
        {
            "id": "iam-password-minimum-length-too-short_v004",
            "context": "Implement comprehensive password policy"
        }
    ],
    "iam-password-expiration-disabled": [
        {
            "id": "iam-password-expiration-disabled_v001",
            "context": "Password expiration is disabled"
        },
        {
            "id": "iam-password-expiration-disabled_v002",
            "context": "# Enable password expiration\n aws iam update-account-password-policy \\\n  --max-password-age 90 \\\n  --allow-users-to-change-password"
        },
        {
            "id": "iam-password-expiration-disabled_v003",
            "context": "Full password policy configuration"
        },
        {
            "id": "iam-password-expiration-disabled_v004",
            "context": "Enable with hard expiry"
        }
    ],
    "iam-password-reuse-enabled": [
        {
            "id": "iam-password-reuse-enabled_v001",
            "context": "Password reuse is not prevented"
        },
        {
            "id": "iam-password-reuse-enabled_v002",
            "context": "# Prevent reuse of last 24 passwords\n aws iam update-account-password-policy \\\n  --password-reuse-prevention 24"
        },
        {
            "id": "iam-password-reuse-enabled_v003",
            "context": "Comprehensive password controls"
        },
        {
            "id": "iam-password-reuse-enabled_v004",
            "context": "Higher reuse prevention for compliance"
        }
    ],
    "iam-root-account-has-active-keys": [
        {
            "id": "iam-root-account-has-active-keys_v001",
            "context": "Root account has active access keys"
        },
        {
            "id": "iam-root-account-has-active-keys_v002",
            "context": "# 1. List root access keys (via credential report)\n aws iam generate-credential-report\n aws iam get-credential-report --output text | base64 -d | head -2\n \n # 2. Delete root access keys\n # IMPORTANT: Get key IDs first from credential report\n aws iam delete-access-key \\\n  --access-key-id AKIAXXXXXXXXXXXXXXXX\n \n # Note: Root access key operations must be done\n # while logged in as root user\n \n # 3. Verify no keys remain\n aws iam generate-credential-report\n sleep 5\n aws iam get-credential-report --output text | base64 -d | grep '<root_account>'"
        },
        {
            "id": "iam-root-account-has-active-keys_v003",
            "context": "Preserve key ID for audit trail"
        },
        {
            "id": "iam-root-account-has-active-keys_v004",
            "context": "Monitor and prevent key creation"
        }
    ],
    "iam-credentials-unused-90-days": [
        {
            "id": "iam-credentials-unused-90-days_v001",
            "context": "Credentials unused for 90+ days not disabled"
        },
        {
            "id": "iam-credentials-unused-90-days_v002",
            "context": "# 1. Generate credential report\n aws iam generate-credential-report\n sleep 5\n aws iam get-credential-report --output text | base64 -d > credentials.csv\n \n # 2. Identify users with old credentials\n # (Parse credentials.csv for password_last_used and access_key_last_used > 90 days)\n \n # 3. Disable access keys\n aws iam update-access-key \\\n  --user-name username \\\n  --access-key-id AKIAXXXXXXXXXXXXXXXX \\\n  --status Inactive\n \n # 4. For console users, remove console access if not needed\n aws iam delete-login-profile --user-name username\n \n # 5. Or just delete the access key\n aws iam delete-access-key \\\n  --user-name username \\\n  --access-key-id AKIAXXXXXXXXXXXXXXXX"
        },
        {
            "id": "iam-credentials-unused-90-days_v003",
            "context": "Grace period with notifications"
        },
        {
            "id": "iam-credentials-unused-90-days_v004",
            "context": "Automated credential rotation policy"
        }
    ],
    "iam-lack-of-key-rotation-90-days": [
        {
            "id": "iam-lack-of-key-rotation-90-days_v001",
            "context": "Access keys not rotated in 90+ days"
        },
        {
            "id": "iam-lack-of-key-rotation-90-days_v002",
            "context": "# 1. Create new access key for user\n aws iam create-access-key --user-name username\n \n # 2. Provide new key to user/application\n # Update applications/scripts with new key\n \n # 3. Test new key works\n aws sts get-caller-identity\n \n # 4. Deactivate old key\n aws iam update-access-key \\\n  --user-name username \\\n  --access-key-id AKIAOLD16DIGITID \\\n  --status Inactive\n \n # 5. Wait 24-48 hours, monitor for issues\n \n # 6. Delete old key\n aws iam delete-access-key \\\n  --user-name username \\\n  --access-key-id AKIAOLD16DIGITID"
        },
        {
            "id": "iam-lack-of-key-rotation-90-days_v003",
            "context": "Scheduled reminders for key rotation"
        },
        {
            "id": "iam-lack-of-key-rotation-90-days_v004",
            "context": "Implement IAM Access Analyzer"
        }
    ],
    "iam-user-without-mfa": [
        {
            "id": "iam-user-without-mfa_v001",
            "context": "IAM user without MFA enabled"
        },
        {
            "id": "iam-user-without-mfa_v002",
            "context": "# Manual process - users must enable their own MFA:\n \n # 1. User logs in to AWS Console\n # 2. Goes to \"Security Credentials\"\n # 3. Clicks \"Assign MFA device\"\n # 4. Chooses \"Virtual MFA device\"\n # 5. Scans QR code with authenticator app\n # (Google Authenticator, Authy, Microsoft Authenticator)\n # 6. Enters two consecutive MFA codes\n # 7. Activates device\n \n # To verify via CLI (as admin):\n aws iam list-mfa-devices --user-name username\n \n # Generate credential report to audit all users:\n aws iam generate-credential-report\n sleep 5\n aws iam get-credential-report --output text | base64 -d | grep -i mfa"
        },
        {
            "id": "iam-user-without-mfa_v003",
            "context": "Force MFA enrollment"
        },
        {
            "id": "iam-user-without-mfa_v004",
            "context": "Monitor MFA compliance with AWS Config"
        }
    ],
    "s3_bucket_world_listable_anonymous": [
        {
            "id": "s3_bucket_world_listable_anonymous_v001",
            "context": "The bucket was accidentally made public and should be completely private (e.g., internal application data, backups, logs)."
        },
        {
            "id": "s3_bucket_world_listable_anonymous_v002",
            "context": "The bucket needs to be accessed by specific AWS accounts or services (e.g., CloudFront, partner accounts)."
        },
        {
            "id": "s3_bucket_world_listable_anonymous_v003",
            "context": "The bucket hosts a static website that needs public read access (e.g., public documentation, marketing site)."
        },
        {
            "id": "s3_bucket_world_listable_anonymous_v004",
            "context": "The bucket needs temporary public access for a specific use case (e.g., public data sharing, compliance requirement)."
        }
    ],
    "s3_bucket_permissions_world_readable_anonymous": [
        {
            "id": "s3_bucket_permissions_world_readable_anonymous_v001",
            "context": "The bucket ACL grants read permissions to AllUsers (anonymous) and should be restricted (e.g., private application data, internal documents)."
        },
        {
            "id": "s3_bucket_permissions_world_readable_anonymous_v002",
            "context": "The bucket needs read access for specific IAM users/roles only (e.g., application access, team access)."
        },
        {
            "id": "s3_bucket_permissions_world_readable_anonymous_v003",
            "context": "The bucket serves content via CloudFront but has public ACL (should use OAC instead)."
        },
        {
            "id": "s3_bucket_permissions_world_readable_anonymous_v004",
            "context": "ACL is public to support legacy applications that require it."
        }
    ]
}