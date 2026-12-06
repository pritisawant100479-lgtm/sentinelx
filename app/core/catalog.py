"""Event-name catalogues used by the detection rules.

These are deliberately plain data so analysts can review and extend them.
"""

AUTH_EVENTS = {"ConsoleLogin", "GetSessionToken", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity"}
LOGIN_EVENTS = {"ConsoleLogin"}

# IAM actions that change who can do what.
PERMISSION_EVENTS = {
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy",
    "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "AddUserToGroup", "CreateAccessKey", "UpdateAssumeRolePolicy", "CreateLoginProfile",
    "UpdateLoginProfile", "CreateRole", "CreateUser",
}

# Security-control changes -> baseline severity points (see SX-006).
SECURITY_CONFIG_EVENTS = {
    "StopLogging": 45, "DeleteTrail": 45, "UpdateTrail": 25, "PutEventSelectors": 25,
    "DeleteDetector": 40, "DeleteFlowLogs": 35, "DeleteConfigRule": 30,
    "StopConfigurationRecorder": 35, "DeletePublicAccessBlock": 35,
    "PutBucketPublicAccessBlock": 20, "DeleteBucketEncryption": 30,
    "PutBucketPolicy": 20, "DisableKey": 30, "ScheduleKeyDeletion": 35,
    "AuthorizeSecurityGroupIngress": 20, "DeactivateMFADevice": 35,
    "DeleteVirtualMFADevice": 35,
}

STORAGE_READ_EVENTS = {"GetObject", "ListObjects", "ListObjectsV2", "CopyObject", "ListBuckets", "GetBucketAcl"}
STORAGE_EVENTS = STORAGE_READ_EVENTS | {"PutObject", "DeleteObject", "DeleteObjects"}

# Actions a privileged account performs that deserve extra scrutiny out of hours.
PRIVILEGED_SENSITIVE_EVENTS = PERMISSION_EVENTS | set(SECURITY_CONFIG_EVENTS) | {"DeleteUser", "DeleteRole"}

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("new", "investigating", "resolved", "false_positive")
