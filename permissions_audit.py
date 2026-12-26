#!/usr/bin/env python3
"""
Entra ID Default Permissions, Groups & Devices Auditor v1.0.0
Automated checks for Section 9 of cloud security assessment runbook.

Requires: az login (Azure CLI authenticated session)
Permissions: Global Reader (minimum), Policy.Read.All, Directory.Read.All

Usage:
    python3 permissions_audit.py              # standard run
    python3 permissions_audit.py -v           # verbose (show API calls and debug info)
    python3 permissions_audit.py -o results   # write output files to ./results/
"""

VERSION = "1.0.1"

import argparse, csv, json, os, subprocess, sys, textwrap
from collections import defaultdict, namedtuple
from datetime import datetime

# ───────────────────────────────────────────────────────────────
# Constants
# ───────────────────────────────────────────────────────────────

class C:
    """ANSI colour helpers."""
    RST = "\033[0m"; BLD = "\033[1m"
    RED = "\033[91m"; GRN = "\033[92m"; YEL = "\033[93m"
    CYN = "\033[96m"; GRY = "\033[90m"; MAG = "\033[95m"
    BLU = "\033[94m"; ORG = "\033[38;5;214m"; WHT = "\033[97m"

    @staticmethod
    def sev(s):
        return {"CRITICAL": f"{C.RED}{C.BLD}CRITICAL{C.RST}",
                "HIGH": f"{C.RED}HIGH{C.RST}", "MEDIUM": f"{C.YEL}MEDIUM{C.RST}",
                "LOW": f"{C.CYN}LOW{C.RST}", "INFO": f"{C.WHT}INFO{C.RST}"}.get(s, s)

Finding = namedtuple("Finding", "sec sev finding target evidence rec", defaults=("", "", ""))

SECTIONS = {
    1:  ("Application Registration Permissions",
         "Whether non-admin users can register applications in Entra ID",
         "GET /v1.0/policies/authorizationPolicy → defaultUserRolePermissions.allowedToCreateApps"),
    2:  ("Tenant Creation Restrictions",
         "Whether non-admin users can create new Entra ID tenants",
         "GET /v1.0/policies/authorizationPolicy → defaultUserRolePermissions.allowedToCreateTenants"),
    3:  ("Admin Portal Access Restriction",
         "Whether non-admin access to the Entra administration portal is restricted",
         "GET /v1.0/policies/authorizationPolicy → blockMsolPowerShell and restrictNonAdminUsers"),
    4:  ("Azure Management Conditional Access",
         "Whether Conditional Access policies restrict access to Azure management endpoints",
         "GET /v1.0/identity/conditionalAccess/policies filtered for Azure Management app ID"),
    5:  ("User Consent Configuration",
         "What application permissions users can grant without admin approval",
         "GET /v1.0/policies/authorizationPolicy → permissionGrantPoliciesAssigned"),
    6:  ("Admin Consent Workflow",
         "Whether an admin-consent request and review workflow is configured",
         "GET /v1.0/policies/adminConsentRequestPolicy"),
    7:  ("Group Creation Controls",
         "Whether non-admin users can create security groups and Microsoft 365 groups",
         "GET /v1.0/policies/authorizationPolicy + GET /v1.0/groupSettings"),
    8:  ("Sensitive Group Ownership",
         "Whether non-admin users own role-assignable groups that could enable privilege escalation",
         "GET /v1.0/groups?$filter=isAssignableToRole eq true then /owners"),
    9:  ("Device Registration Scope",
         "Who is allowed to register or join devices to the tenant",
         "GET /v1.0/policies/deviceRegistrationPolicy or beta fallback"),
    10: ("Device Registration MFA Controls",
         "Whether MFA is required for device registration or join via CA policy or legacy toggle",
         "GET /v1.0/identity/conditionalAccess/policies filtered for device registration user action"),
}

AZURE_MGMT_APP_ID = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

def _finding_title(sec, sev):
    t = {
        (1, "MEDIUM"): "Unrestricted Application Registration",
        (1, "INFO"):   "Application Registration Settings",
        (2, "MEDIUM"): "Unrestricted Tenant Creation",
        (2, "LOW"):    "Unrestricted Tenant Creation",
        (2, "INFO"):   "Tenant Creation Settings",
        (3, "MEDIUM"): "Admin Portal and PowerShell Access Unrestricted",
        (3, "INFO"):   "Admin Portal Access Setting",
        (4, "MEDIUM"): "No Conditional Access for Azure Management",
        (4, "INFO"):   "Azure Management CA Coverage",
        (5, "HIGH"):   "Broad Application Consent Enabled",
        (5, "MEDIUM"): "Limited Application Consent Enabled",
        (5, "INFO"):   "Application Consent Configuration",
        (6, "MEDIUM"): "Admin Consent Workflow Not Enabled",
        (6, "INFO"):   "Admin Consent Workflow Configuration",
        (7, "MEDIUM"): "Unrestricted Group Creation",
        (7, "LOW"):    "Partially Restricted Group Creation",
        (7, "INFO"):   "Group Creation Controls",
        (8, "HIGH"):   "Non-Admin Owns Privileged Group",
        (8, "MEDIUM"): "Non-Admin Owns Privileged Group",
        (8, "INFO"):   "Sensitive Group Ownership Review",
        (9, "MEDIUM"): "Unrestricted Device Registration",
        (9, "INFO"):   "Device Registration Scope",
        (10, "MEDIUM"): "No MFA Required for Device Registration",
        (10, "LOW"):   "Legacy Device MFA Toggle Active Without CA Policy",
        (10, "INFO"):  "Device Registration MFA Controls",
    }
    return t.get((sec, sev), f"Default Permissions Finding")

# ───────────────────────────────────────────────────────────────
# Graph API helper
# ───────────────────────────────────────────────────────────────

def graph(url, label="", verbose=False):
    """Call Microsoft Graph via az rest. Returns parsed JSON or None."""
    if verbose:
        print(f"  {C.WHT}API → {url}{C.RST}")
    try:
        r = subprocess.run(
            ["az", "rest", "--method", "GET", "--url", url],
            capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            err = r.stderr.strip()
            short = err[:200] if err else "unknown error"
            print(f"  {C.YEL}⚠ {label or url}: {short}{C.RST}")
            if verbose and len(err) > 200:
                print(f"    {C.WHT}{err}{C.RST}")
            # Try beta fallback
            if "/v1.0/" in url:
                beta_url = url.replace("/v1.0/", "/beta/", 1)
                if verbose:
                    print(f"  {C.WHT}Trying beta fallback → {beta_url}{C.RST}")
                r2 = subprocess.run(
                    ["az", "rest", "--method", "GET", "--url", beta_url],
                    capture_output=True, text=True, timeout=30)
                if r2.returncode == 0:
                    data = json.loads(r2.stdout)
                    if verbose:
                        print(f"  {C.GRN}✓ {label} succeeded via beta endpoint{C.RST}")
                    return data
                else:
                    err2 = r2.stderr.strip()[:200]
                    print(f"  {C.YEL}⚠ Beta fallback also failed: {err2}{C.RST}")
            return None
        data = json.loads(r.stdout)
        if verbose:
            size = len(r.stdout)
            print(f"  {C.GRN}✓ {label}: {size} bytes{C.RST}")
        return data
    except subprocess.TimeoutExpired:
        print(f"  {C.RED}✗ {label}: timed out after 30s{C.RST}")
        return None
    except json.JSONDecodeError:
        print(f"  {C.RED}✗ {label}: invalid JSON response{C.RST}")
        return None

# ───────────────────────────────────────────────────────────────
# Data collection
# ───────────────────────────────────────────────────────────────

def fetch_all(verbose=False):
    data = {}

    # 1. Authorization Policy (backbone for sections 1,2,3,5,7)
    print(f"\n{C.BLD}Fetching authorization policy...{C.RST}")
    auth = graph("https://graph.microsoft.com/v1.0/policies/authorizationPolicy",
                 "Authorization Policy", verbose)
    data["auth_policy"] = auth
    if auth:
        print(f"  {C.GRN}✓ Authorization policy retrieved{C.RST}")
    else:
        print(f"  {C.RED}✗ Could not retrieve authorization policy (critical data source){C.RST}")

    # 2. Conditional Access Policies (for sections 4, 10)
    print(f"\n{C.BLD}Fetching Conditional Access policies...{C.RST}")
    policies = []
    url = "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
    while url:
        resp = graph(url, "CA Policies", verbose)
        if resp and "value" in resp:
            policies.extend(resp["value"])
            url = resp.get("@odata.nextLink")
        else:
            break
    data["ca_policies"] = policies
    print(f"  {C.GRN}✓ Retrieved {len(policies)} Conditional Access policies{C.RST}")

    # 3. Group Settings (for section 7 M365 group creation)
    print(f"\n{C.BLD}Fetching group settings...{C.RST}")
    gs = graph("https://graph.microsoft.com/v1.0/groupSettings", "Group Settings", verbose)
    data["group_settings"] = gs

    # 4. Admin Consent Request Policy (for section 6)
    print(f"\n{C.BLD}Fetching admin consent request policy...{C.RST}")
    acrp = graph("https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy",
                 "Admin Consent Policy", verbose)
    data["admin_consent"] = acrp

    # 5. Device Registration Policy (for sections 9, 10)
    print(f"\n{C.BLD}Fetching device registration policy...{C.RST}")
    drp = graph("https://graph.microsoft.com/v1.0/policies/deviceRegistrationPolicy",
                "Device Registration Policy", verbose)
    data["device_reg_policy"] = drp

    # 6. Role-assignable groups (for section 8)
    print(f"\n{C.BLD}Fetching role-assignable groups...{C.RST}")
    rag = graph("https://graph.microsoft.com/v1.0/groups?$filter=isAssignableToRole eq true"
                "&$select=id,displayName,description",
                "Role-Assignable Groups", verbose)
    role_groups = rag.get("value", []) if rag else []
    data["role_assignable_groups"] = role_groups
    print(f"  Found {len(role_groups)} role-assignable group(s)")

    # 7. Owners of each role-assignable group (sampled, max 50)
    group_owners = {}
    if role_groups:
        print(f"\n{C.BLD}Fetching owners for role-assignable groups...{C.RST}")
        for g in role_groups[:50]:
            gid = g["id"]
            owners = graph(
                f"https://graph.microsoft.com/v1.0/groups/{gid}/owners"
                f"?$select=id,displayName,userPrincipalName",
                f"Owners of {g.get('displayName','')}", verbose)
            group_owners[gid] = owners.get("value", []) if owners else []
    data["group_owners"] = group_owners

    # 8. Admin role members (for cross-referencing group owners)
    print(f"\n{C.BLD}Fetching admin role members...{C.RST}")
    admin_upns = set()
    roles = graph("https://graph.microsoft.com/v1.0/directoryRoles?$select=id,displayName",
                  "Directory Roles", verbose)
    if roles and "value" in roles:
        key_roles = {"Global Administrator", "Privileged Role Administrator",
                     "Security Administrator", "Groups Administrator"}
        for r in roles["value"]:
            if r.get("displayName") in key_roles:
                members = graph(
                    f"https://graph.microsoft.com/v1.0/directoryRoles/{r['id']}/members"
                    f"?$select=id,userPrincipalName",
                    f"Members of {r['displayName']}", verbose)
                if members and "value" in members:
                    for m in members["value"]:
                        upn = m.get("userPrincipalName", "")
                        if upn:
                            admin_upns.add(upn.lower())
    data["admin_upns"] = admin_upns
    print(f"  Identified {len(admin_upns)} admin account(s)")

    return data

# ───────────────────────────────────────────────────────────────
# Analysis functions
# ───────────────────────────────────────────────────────────────

def a01_app_registration(d, verbose):
    """Section 1: Application Registration Permissions."""
    findings = []
    auth = d.get("auth_policy")
    if not auth:
        findings.append(Finding(1, "INFO",
            "Could not retrieve authorization policy. Verify application registration settings manually in the browser.",
            evidence="API call to /v1.0/policies/authorizationPolicy failed or returned AccessDenied.",
            rec="Open the Entra admin center, search 'User settings' and check the 'Users can register applications' toggle. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.allowedToCreateApps"))
        return findings

    perms = auth.get("defaultUserRolePermissions", {})
    allowed = perms.get("allowedToCreateApps", None)

    if allowed is True:
        findings.append(Finding(1, "MEDIUM",
            "Non-admin users can register applications in Entra ID without admin approval. "
            "This enables consent phishing attacks where an attacker registers a malicious app "
            "and tricks users into granting it access to company data.",
            evidence=f"authorizationPolicy.defaultUserRolePermissions.allowedToCreateApps = {allowed}. "
                     f"Any authenticated user can create app registrations via the portal, Graph API, or PowerShell.",
            rec="Restrict application registration to admins only. "
                "Portal: search 'User settings' in the Entra admin center, set 'Users can register applications' to No. "
                "Also review the application inventory and user-consent policy to assess existing exposure. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.allowedToCreateApps"))
    else:
        findings.append(Finding(1, "INFO",
            f"Application registration is restricted to admins (allowedToCreateApps = {allowed}).",
            evidence=f"authorizationPolicy.defaultUserRolePermissions.allowedToCreateApps = {allowed}."))
    return findings


def a02_tenant_creation(d, verbose):
    """Section 2: Tenant Creation Restrictions."""
    findings = []
    auth = d.get("auth_policy")
    if not auth:
        findings.append(Finding(2, "INFO",
            "Could not retrieve authorization policy. Verify tenant creation settings manually.",
            evidence="API call to /v1.0/policies/authorizationPolicy failed.",
            rec="Open the Entra admin center, search 'User settings' and check tenant creation restriction."))
        return findings

    perms = auth.get("defaultUserRolePermissions", {})
    allowed = perms.get("allowedToCreateTenants", None)

    if allowed is True:
        findings.append(Finding(2, "LOW",
            "Non-admin users can create new Entra ID tenants. The creator becomes Global Administrator "
            "in the new tenant only, and the new tenant does not inherit the original tenant's security controls. "
            "This is primarily a governance concern rather than a direct security vulnerability.",
            evidence=f"authorizationPolicy.defaultUserRolePermissions.allowedToCreateTenants = {allowed}.",
            rec="Restrict tenant creation to admins if organizational policy requires it. "
                "Portal: search 'User settings' in the Entra admin center, set "
                "'Restrict non-admin users from creating tenants' to Yes. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.allowedToCreateTenants"))
    else:
        findings.append(Finding(2, "INFO",
            f"Tenant creation is restricted (allowedToCreateTenants = {allowed}).",
            evidence=f"authorizationPolicy.defaultUserRolePermissions.allowedToCreateTenants = {allowed}."))
    return findings


def a03_portal_restriction(d, verbose):
    """Section 3: Admin Portal Access Restriction."""
    findings = []
    auth = d.get("auth_policy")
    if not auth:
        findings.append(Finding(3, "INFO",
            "Could not retrieve authorization policy. Verify portal restriction manually.",
            evidence="API call failed.",
            rec="Open the Entra admin center, search 'User settings' and check portal restriction toggle."))
        return findings

    block_msol = auth.get("blockMsolPowerShell", None)
    # Check for newer restrictNonAdminUsers field (may be in beta only)
    restrict_portal = auth.get("restrictNonAdminUsers", None)

    details = []
    if block_msol is not None:
        details.append(f"blockMsolPowerShell = {block_msol}")
    if restrict_portal is not None:
        details.append(f"restrictNonAdminUsers = {restrict_portal}")

    evidence_str = "; ".join(details) if details else "Portal restriction fields not found in API response"

    # This is always INFO per runbook guidance: "Treat it as friction, not a security boundary"
    findings.append(Finding(3, "INFO",
        f"Admin portal access settings recorded. {evidence_str}. "
        f"Note: the portal restriction toggle is friction only, not a security boundary. "
        f"It does not block Graph API or PowerShell access, and many deep links remain reachable. "
        f"For actual restriction of Azure management, review Conditional Access policies targeting "
        f"the Windows Azure Service Management API (see Section 4).",
        evidence=f"authorizationPolicy response: {evidence_str}. "
                 f"The portal restriction does not prevent access via Graph API, PowerShell, or direct deep links.",
        rec="To meaningfully restrict Azure management access, create a Conditional Access policy targeting "
            "the Windows Azure Service Management API rather than relying on the portal toggle. "
            "Portal: search 'Conditional Access' in the Entra admin center, create a new policy, "
            "under Target resources select 'Windows Azure Service Management API', "
            "and set appropriate Grant controls. "
            "CLI to verify portal setting: az rest --method GET --url "
            "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
            "--query blockMsolPowerShell"))
    return findings


def a04_azure_mgmt_ca(d, verbose):
    """Section 4: Azure Management Conditional Access."""
    findings = []
    policies = d.get("ca_policies", [])

    azure_mgmt_policies = []
    for p in policies:
        if p.get("state") != "enabled":
            continue
        apps = p.get("conditions", {}).get("applications", {})
        inc = apps.get("includeApplications", [])
        if AZURE_MGMT_APP_ID in inc or "All" in inc:
            azure_mgmt_policies.append(p)

    if not azure_mgmt_policies:
        findings.append(Finding(4, "MEDIUM",
            "No enabled Conditional Access policy targets the Windows Azure Service Management API "
            "(app ID 797f4846-ba00-4fd7-ba43-dac1f8f63013). Any authenticated user, including those with "
            "only the portal restriction toggle enabled, can access Azure management via Graph API, "
            "PowerShell, or CLI without additional controls.",
            evidence=f"Reviewed {len(policies)} Conditional Access policies. None target the Azure Management "
                     f"application ID ({AZURE_MGMT_APP_ID}) or 'All cloud apps' with management-relevant controls.",
            rec="Create a Conditional Access policy targeting the Windows Azure Service Management API. "
                "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                "Under Target resources > Cloud apps > Include, select 'Windows Azure Service Management API'. "
                "Under Grant, select 'Require multifactor authentication' or 'Block access' as appropriate. "
                "CLI to list current CA policies: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
    else:
        names = "; ".join(p.get("displayName", "unnamed") for p in azure_mgmt_policies)
        findings.append(Finding(4, "INFO",
            f"Found {len(azure_mgmt_policies)} enabled Conditional Access policy(ies) covering Azure management access.",
            target=names,
            evidence=f"Policies targeting Azure Management or All cloud apps: {names}. "
                     f"These provide control beyond the portal restriction toggle.",
            rec="Periodically review these policies to ensure grant controls remain appropriate. "
                "CLI: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
    return findings


def a05_user_consent(d, verbose):
    """Section 5: User Consent Configuration."""
    findings = []
    auth = d.get("auth_policy")
    if not auth:
        findings.append(Finding(5, "INFO",
            "Could not retrieve authorization policy. Verify user consent settings manually.",
            evidence="API call failed.",
            rec="Open the Entra admin center, navigate to Enterprise apps > Consent and permissions > User consent settings."))
        return findings

    perms = auth.get("defaultUserRolePermissions", {})
    policies_assigned = perms.get("permissionGrantPoliciesAssigned", [])

    # Determine consent posture
    has_self_consent = [p for p in policies_assigned if "ManagePermissionGrantsForSelf" in p]

    if not has_self_consent:
        findings.append(Finding(5, "INFO",
            "User consent is disabled. Users cannot grant application permissions without admin approval.",
            evidence=f"permissionGrantPoliciesAssigned = {policies_assigned}. "
                     f"No ManagePermissionGrantsForSelf policy assigned.",
            rec="No action required. This is the most restrictive setting. "
                "Ensure the admin consent workflow is enabled so users have a path to request access. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.permissionGrantPoliciesAssigned"))
    elif any("legacy" in p.lower() for p in has_self_consent):
        findings.append(Finding(5, "HIGH",
            "User consent is set to the broadest option: users can grant any application access to company data "
            "without admin review. This is the highest-risk consent setting. An attacker can register a malicious "
            "app and trick users into granting it Mail.Read, Files.ReadWrite, or other sensitive permissions.",
            evidence=f"permissionGrantPoliciesAssigned includes: {', '.join(has_self_consent)}. "
                     f"The 'legacy' policy allows consent to any permissions from any publisher.",
            rec="Restrict user consent to verified publishers with low-impact permissions, or disable user consent entirely. "
                "Portal: search 'Enterprise applications' in the Entra admin center, then Consent and permissions > "
                "User consent settings. Select 'Allow user consent for apps from verified publishers, for selected permissions' "
                "or 'Do not allow user consent'. "
                "Also review existing consent grants to identify apps already granted broad access. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.permissionGrantPoliciesAssigned"))
    elif any("low" in p.lower() or "recommended" in p.lower() for p in has_self_consent):
        findings.append(Finding(5, "MEDIUM",
            "User consent is limited to verified publishers with selected low-impact permissions. "
            "This reduces risk compared to broad consent but the classification of 'low impact' permissions "
            "should be reviewed. The label alone does not show which permissions users may grant.",
            evidence=f"permissionGrantPoliciesAssigned includes: {', '.join(has_self_consent)}. "
                     f"Users can consent to permissions classified as low-impact from verified publishers only.",
            rec="Review the permissions classified as low-impact to ensure they align with organizational risk tolerance. "
                "Portal: search 'Enterprise applications' in the Entra admin center, then Consent and permissions > "
                "Permission classifications to review which permissions are classified as low-impact. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.permissionGrantPoliciesAssigned"))
    else:
        findings.append(Finding(5, "MEDIUM",
            f"User consent policy assigned but posture is non-standard. Manual review recommended.",
            evidence=f"permissionGrantPoliciesAssigned = {policies_assigned}. "
                     f"Self-consent policies: {has_self_consent}.",
            rec="Review consent configuration in the Entra admin center. "
                "Portal: search 'Enterprise applications', then Consent and permissions > User consent settings."))
    return findings


def a06_admin_consent_workflow(d, verbose):
    """Section 6: Admin Consent Workflow."""
    findings = []
    acrp = d.get("admin_consent")

    if not acrp:
        findings.append(Finding(6, "INFO",
            "Could not retrieve admin consent request policy via API. This endpoint may require "
            "additional permissions or may not be accessible via az rest. Verify manually in the browser.",
            evidence="API call to /v1.0/policies/adminConsentRequestPolicy failed or returned AccessDenied. "
                     "Beta fallback was also attempted.",
            rec="Open the Entra admin center, search 'Enterprise applications', then Consent and permissions > "
                "Admin consent settings. Verify whether admin consent requests are enabled, "
                "who the designated reviewers are, and whether notifications and expiry are configured. "
                "CLI attempt: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy'"))
        return findings

    is_enabled = acrp.get("isEnabled", False)
    reviewers = acrp.get("reviewers", [])
    notify = acrp.get("notifyReviewers", None)
    reminders = acrp.get("remindersEnabled", None)
    expiry_days = acrp.get("requestDurationInDays", None)

    if not is_enabled:
        findings.append(Finding(6, "MEDIUM",
            "The admin consent workflow is not enabled. When users encounter apps requiring admin consent, "
            "they have no self-service path to request approval. This can lead to users seeking workarounds "
            "or shadow IT adoption of unapproved applications.",
            evidence=f"adminConsentRequestPolicy.isEnabled = {is_enabled}. "
                     f"Users who need access to apps requiring admin consent have no request mechanism.",
            rec="Enable the admin consent workflow and designate reviewers. "
                "Portal: search 'Enterprise applications' in the Entra admin center, then Consent and permissions > "
                "Admin consent settings. Enable 'Users can request admin consent to apps they are unable to consent to', "
                "add reviewers, enable notifications, and set a request expiry period. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy'"))
    else:
        reviewer_names = "; ".join(
            r.get("query", r.get("queryRoot", "unknown")) for r in reviewers
        ) if reviewers else "none configured"
        findings.append(Finding(6, "INFO",
            f"Admin consent workflow is enabled. Reviewers: {reviewer_names}. "
            f"Notifications: {notify}. Reminders: {reminders}. Request expiry: {expiry_days} days.",
            evidence=f"adminConsentRequestPolicy.isEnabled = {is_enabled}. "
                     f"Reviewer count: {len(reviewers)}. notifyReviewers: {notify}. "
                     f"remindersEnabled: {reminders}. requestDurationInDays: {expiry_days}.",
            rec="Periodically review the designated reviewers and ensure they are actively processing requests. "
                "Portal: search 'Enterprise applications' in the Entra admin center, then Admin consent requests."))
    return findings


def a07_group_creation(d, verbose):
    """Section 7: Group Creation Controls."""
    findings = []
    auth = d.get("auth_policy")
    gs = d.get("group_settings")

    # Security groups from authorizationPolicy
    sec_groups_allowed = None
    if auth:
        perms = auth.get("defaultUserRolePermissions", {})
        sec_groups_allowed = perms.get("allowedToCreateSecurityGroups", None)

    # M365 groups from groupSettings
    m365_groups_allowed = True  # default if no setting exists
    if gs and "value" in gs:
        for template in gs["value"]:
            if template.get("displayName") == "Group.Unified":
                for val in template.get("values", []):
                    if val.get("name") == "EnableGroupCreation":
                        m365_groups_allowed = val.get("value", "True").lower() == "true"
                break

    both_open = (sec_groups_allowed is True) and m365_groups_allowed
    one_open = (sec_groups_allowed is True) or m365_groups_allowed
    sec_str = f"Security groups: allowedToCreateSecurityGroups = {sec_groups_allowed}"
    m365_str = f"Microsoft 365 groups: EnableGroupCreation = {m365_groups_allowed}"

    if both_open:
        findings.append(Finding(7, "MEDIUM",
            "Non-admin users can create both security groups and Microsoft 365 groups. "
            "While ordinary group creation does not permit creating role-assignable groups, "
            "unrestricted group creation can lead to governance issues and uncontrolled access-control containers.",
            evidence=f"{sec_str}. {m365_str}. "
                     f"Any authenticated user can create groups via portal, API, or PowerShell.",
            rec="Restrict group creation to designated users or admins. "
                "Portal: for security groups, search 'User settings' in the Entra admin center. "
                "For Microsoft 365 groups, search 'Groups' then General settings. "
                "To restrict M365 group creation to a specific group: use PowerShell to update the "
                "Group.Unified directory setting's GroupCreationAllowedGroupId property. "
                "CLI to verify security groups: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.allowedToCreateSecurityGroups"))
    elif one_open:
        which = "security groups" if sec_groups_allowed else "Microsoft 365 groups"
        findings.append(Finding(7, "LOW",
            f"Non-admin users can create {which} but the other type is restricted. "
            f"{sec_str}. {m365_str}.",
            evidence=f"{sec_str}. {m365_str}.",
            rec=f"Consider restricting {which} creation as well, or review whether the current split is intentional. "
                "Portal: search 'User settings' and 'Groups' in the Entra admin center."))
    else:
        findings.append(Finding(7, "INFO",
            f"Group creation is restricted. {sec_str}. {m365_str}.",
            evidence=f"{sec_str}. {m365_str}."))
    return findings


def a08_sensitive_group_ownership(d, verbose):
    """Section 8: Sensitive Group Ownership."""
    findings = []
    role_groups = d.get("role_assignable_groups", [])
    group_owners = d.get("group_owners", {})
    admin_upns = d.get("admin_upns", set())

    if not role_groups:
        findings.append(Finding(8, "INFO",
            "No role-assignable groups found in the tenant. Role-assignable groups are the primary "
            "sensitive group type to audit because a group owner can manage membership even when "
            "group creation is disabled.",
            evidence="GET /v1.0/groups?$filter=isAssignableToRole eq true returned 0 results.",
            rec="No action required for role-assignable groups. "
                "Still review sensitive group owners via BloodHound or the Entra admin center Roles and admins page. "
                "A group owner can manage any group they own regardless of group creation settings."))
        return findings

    non_admin_owners = []
    for g in role_groups:
        gid = g["id"]
        gname = g.get("displayName", "unnamed")
        owners = group_owners.get(gid, [])
        for o in owners:
            upn = o.get("userPrincipalName", "")
            if upn and upn.lower() not in admin_upns:
                non_admin_owners.append(f"{upn} owns '{gname}'")

    if non_admin_owners:
        sev = "HIGH" if len(non_admin_owners) >= 3 else "MEDIUM"
        owner_list = "; ".join(non_admin_owners)
        findings.append(Finding(8, sev,
            f"{len(non_admin_owners)} non-admin user(s) own role-assignable groups. "
            f"A group owner can add or remove members from the group. If the group is assigned an admin role, "
            f"the owner can effectively grant themselves or others that admin role, enabling privilege escalation.",
            target=owner_list,
            evidence=f"Enumerated owners of {len(role_groups)} role-assignable groups and cross-referenced with "
                     f"{len(admin_upns)} admin role members (Global Admin, Privileged Role Admin, Security Admin, Groups Admin). "
                     f"Non-admin owners found: {owner_list}.",
            rec="Remove non-admin owners from role-assignable groups or promote them to an appropriate admin role if ownership is intentional. "
                "Portal: search 'Groups' in the Entra admin center, open each role-assignable group, "
                "go to Owners, and remove any non-admin users. "
                "To view which role the group is assigned to: search 'Roles and administrators' and find the group. "
                "CLI to verify group owners: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/groups/{group-id}/owners?$select=displayName,userPrincipalName'"))
    else:
        group_names = "; ".join(g.get("displayName", "unnamed") for g in role_groups)
        findings.append(Finding(8, "INFO",
            f"Found {len(role_groups)} role-assignable group(s): {group_names}. "
            f"All owners are admin-role holders. No privilege escalation path via group ownership.",
            target=group_names,
            evidence=f"Enumerated owners of {len(role_groups)} role-assignable groups. "
                     f"All owners hold admin roles (Global Admin, Privileged Role Admin, Security Admin, or Groups Admin)."))
    return findings


def a09_device_registration(d, verbose):
    """Section 9: Device Registration Scope."""
    findings = []
    drp = d.get("device_reg_policy")

    if not drp:
        findings.append(Finding(9, "INFO",
            "Could not retrieve device registration policy via API. This endpoint may require additional "
            "permissions or may not be accessible via az rest. Verify device settings manually in the browser.",
            evidence="API call to /v1.0/policies/deviceRegistrationPolicy failed or returned AccessDenied. "
                     "Beta fallback was also attempted.",
            rec="Open the Entra admin center, search 'Device settings' under Entra ID > Devices. "
                "Record who may register or join devices (all users, selected, or none). "
                "CLI attempt: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/deviceRegistrationPolicy'"))
        return findings

    # Parse registration and join scopes
    reg = drp.get("azureADRegistration", {})
    join = drp.get("azureADJoin", {})
    reg_scope = reg.get("appliesTo", reg.get("allowedToRegister", "unknown"))
    join_scope = join.get("appliesTo", join.get("allowedToJoin", "unknown"))

    # Legacy MFA toggle
    mfa_config = drp.get("multiFactorAuthConfiguration", "unknown")

    # Store for Section 10 to reference
    d["_device_legacy_mfa"] = mfa_config

    all_open = str(reg_scope).lower() in ("all", "everyone", "1") or str(join_scope).lower() in ("all", "everyone", "1")

    if all_open:
        findings.append(Finding(9, "MEDIUM",
            f"Device registration or join is open to all users. Registration scope: {reg_scope}. "
            f"Join scope: {join_scope}. Without restriction, any authenticated user can add devices to the tenant, "
            f"potentially enrolling unmanaged or attacker-controlled devices.",
            evidence=f"deviceRegistrationPolicy: azureADRegistration.appliesTo = {reg_scope}, "
                     f"azureADJoin.appliesTo = {join_scope}. "
                     f"Legacy MFA toggle (multiFactorAuthConfiguration) = {mfa_config}.",
            rec="Restrict device registration and join to designated users or groups. "
                "Portal: search 'Device settings' in the Entra admin center under Entra ID > Devices. "
                "Change 'Users may join devices to Microsoft Entra' and 'Users may register their devices' "
                "from All to Selected, and specify authorized groups. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/deviceRegistrationPolicy'"))
    else:
        findings.append(Finding(9, "INFO",
            f"Device registration and join are restricted. Registration scope: {reg_scope}. "
            f"Join scope: {join_scope}. Legacy MFA toggle: {mfa_config}.",
            evidence=f"deviceRegistrationPolicy: azureADRegistration.appliesTo = {reg_scope}, "
                     f"azureADJoin.appliesTo = {join_scope}. "
                     f"multiFactorAuthConfiguration = {mfa_config}."))
    return findings


def a10_device_mfa(d, verbose):
    """Section 10: Device Registration MFA Controls."""
    findings = []
    policies = d.get("ca_policies", [])
    legacy_mfa = d.get("_device_legacy_mfa", "unknown")
    drp = d.get("device_reg_policy")

    # Find CA policies targeting device registration user action
    device_ca_policies = []
    for p in policies:
        if p.get("state") != "enabled":
            continue
        apps = p.get("conditions", {}).get("applications", {})
        user_actions = apps.get("includeUserActions", [])
        if any("registerdevice" in ua.lower() for ua in user_actions):
            device_ca_policies.append(p)

    has_ca = len(device_ca_policies) > 0
    legacy_on = str(legacy_mfa).lower() in ("required", "1", "true")

    if has_ca:
        names = "; ".join(p.get("displayName", "unnamed") for p in device_ca_policies)
        # Per runbook: when CA user action is configured, legacy toggle should be No
        note = ""
        if legacy_on:
            note = (" Note: the legacy 'Require MFA to register or join devices' toggle is also enabled. "
                    "Microsoft recommends setting the legacy toggle to No when a CA policy handles device "
                    "registration so the CA policy is enforced properly.")
        findings.append(Finding(10, "INFO",
            f"Found {len(device_ca_policies)} enabled Conditional Access policy(ies) targeting device registration.{note}",
            target=names,
            evidence=f"CA policies with includeUserActions containing 'urn:user:registerdevice': {names}. "
                     f"Legacy MFA toggle (multiFactorAuthConfiguration) = {legacy_mfa}.",
            rec="Periodically review the device registration CA policy to ensure grant controls remain appropriate. "
                "If the legacy MFA toggle is also enabled, consider disabling it so the CA policy takes precedence. "
                "Portal: search 'Conditional Access' in the Entra admin center, review policies targeting "
                "'Register or join devices' under Target resources > User actions."))
    elif legacy_on and not has_ca:
        findings.append(Finding(10, "LOW",
            "Device registration MFA is enforced only via the legacy toggle, not a Conditional Access policy. "
            "The legacy toggle provides basic MFA enforcement but lacks the granularity of CA policies "
            "(no exclusions, no authentication strength, no device platform conditions).",
            evidence=f"Legacy multiFactorAuthConfiguration = {legacy_mfa}. "
                     f"No CA policy targets the 'Register or join devices' user action.",
            rec="Consider migrating from the legacy device MFA toggle to a Conditional Access policy for more granular control. "
                "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                "Under Target resources > User actions, select 'Register or join devices'. "
                "Under Grant, select 'Require multifactor authentication' or an authentication strength. "
                "Then set the legacy toggle to No in Device settings."))
    elif drp is None:
        findings.append(Finding(10, "INFO",
            "Device registration policy could not be retrieved. Legacy MFA toggle status is unknown. "
            "No CA policy targeting device registration was found among the retrieved policies. "
            "Verify MFA requirements for device registration manually in the browser.",
            evidence=f"deviceRegistrationPolicy API call failed. "
                     f"Reviewed {len(policies)} CA policies: none target 'urn:user:registerdevice'.",
            rec="Open the Entra admin center, search 'Device settings' under Entra ID > Devices and check the "
                "legacy 'Require multifactor authentication to register or join devices' toggle. "
                "Then search 'Conditional Access' and check for policies targeting 'Register or join devices'. "
                "CLI: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
    else:
        findings.append(Finding(10, "MEDIUM",
            "No MFA is required for device registration or join. Neither a Conditional Access policy targeting "
            "device registration nor the legacy MFA toggle is active. Any authenticated user who is allowed to "
            "register or join devices can do so with password-only authentication.",
            evidence=f"Legacy multiFactorAuthConfiguration = {legacy_mfa}. "
                     f"Reviewed {len(policies)} CA policies: none target 'urn:user:registerdevice'.",
            rec="Enable MFA for device registration via Conditional Access. "
                "Portal: search 'Conditional Access' in the Entra admin center, then Policies > New Policy. "
                "Under Target resources > User actions, select 'Register or join devices'. "
                "Under Grant, select 'Require multifactor authentication'. Enable the policy. "
                "CLI to verify: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))
    return findings

# ───────────────────────────────────────────────────────────────
# Cross-section conclusions
# ───────────────────────────────────────────────────────────────

def compile_conclusions(all_findings, d):
    conclusions = []

    def _evidence_for(sec, sev_list=None):
        parts = []
        for f in all_findings:
            if f.sec == sec:
                if sev_list is None or f.sev in sev_list:
                    parts.append(f.finding[:200])
        return " | ".join(parts) if parts else "No relevant findings."

    def _targets_for(sec, sev_list=None):
        parts = []
        for f in all_findings:
            if f.sec == sec and f.target:
                if sev_list is None or f.sev in sev_list:
                    parts.append(f.target)
        return "; ".join(parts)

    # 1. App registration + broad consent = consent phishing chain
    has_app_reg = any(f.sec == 1 and f.sev == "MEDIUM" for f in all_findings)
    has_broad_consent = any(f.sec == 5 and f.sev == "HIGH" for f in all_findings)
    if has_app_reg and has_broad_consent:
        ev = (f"Application registration audit: {_evidence_for(1, ('MEDIUM',))}. "
              f"User consent audit: {_evidence_for(5, ('HIGH',))}")
        conclusions.append(Finding(0, "HIGH",
            "COMBINED: Non-admin users can register applications AND users can consent to any permissions. "
            "This creates a complete consent phishing chain: an attacker can register a malicious application "
            "and trick any user into granting it access to company mail, files, or directory data.",
            evidence=ev,
            rec="Restrict application registration and tighten user consent as the highest priority. "
                "Portal: search 'User settings' in the Entra admin center and set 'Users can register applications' to No. "
                "Then search 'Enterprise applications' > Consent and permissions > User consent settings and select "
                "'Allow user consent for apps from verified publishers, for selected permissions' or disable consent entirely. "
                "CLI to verify app registration: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' "
                "--query defaultUserRolePermissions.allowedToCreateApps"))

    # 2. Portal restriction only, no Azure Management CA
    has_no_azure_ca = any(f.sec == 4 and f.sev == "MEDIUM" for f in all_findings)
    if has_no_azure_ca:
        ev = (f"Admin portal restriction audit: {_evidence_for(3, ('INFO',))}. "
              f"Azure Management CA audit: {_evidence_for(4, ('MEDIUM',))}")
        conclusions.append(Finding(0, "MEDIUM",
            "COMBINED: No Conditional Access policy restricts Azure management access. "
            "The admin portal restriction toggle, if enabled, is UI-level friction only and does not prevent "
            "access via Graph API, PowerShell, Azure CLI, or deep links. Without a CA policy targeting "
            "the Windows Azure Service Management API, management access is effectively unrestricted.",
            evidence=ev,
            rec="Create a Conditional Access policy targeting the Windows Azure Service Management API. "
                "Portal: search 'Conditional Access' in the Entra admin center, create a new policy, "
                "under Target resources select 'Windows Azure Service Management API'. "
                "Set Grant to 'Require multifactor authentication' or 'Block access' for non-admin users. "
                "CLI: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'"))

    # 3. Device registration open + no MFA
    has_open_device = any(f.sec == 9 and f.sev == "MEDIUM" for f in all_findings)
    has_no_device_mfa = any(f.sec == 10 and f.sev == "MEDIUM" for f in all_findings)
    if has_open_device and has_no_device_mfa:
        ev = (f"Device registration scope audit: {_evidence_for(9, ('MEDIUM',))}. "
              f"Device registration MFA audit: {_evidence_for(10, ('MEDIUM',))}")
        conclusions.append(Finding(0, "MEDIUM",
            "COMBINED: Device registration is open to all users AND no MFA is required for device join. "
            "An attacker with a stolen password can join an unmanaged device to the tenant with single-factor "
            "authentication, potentially obtaining a device certificate, Intune enrollment, or network access.",
            evidence=ev,
            rec="Restrict device registration to designated users and require MFA for device join via Conditional Access. "
                "Portal: search 'Device settings' in the Entra admin center to restrict who can join devices. "
                "Then search 'Conditional Access', create a new policy targeting 'Register or join devices' "
                "under User actions, and set Grant to 'Require multifactor authentication'. "
                "CLI to verify device policy: az rest --method GET --url "
                "'https://graph.microsoft.com/v1.0/policies/deviceRegistrationPolicy'"))

    return conclusions

# ───────────────────────────────────────────────────────────────
# Output: CSV
# ───────────────────────────────────────────────────────────────

def write_csv(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "permissions_audit_results.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Section", "What This Checks", "Severity", "Finding", "Target", "Evidence", "Recommendation"])
        for fin in all_findings:
            sec_name = SECTIONS.get(fin.sec, ("Cross-Section Conclusion",))[0] if fin.sec else "Cross-Section Conclusion"
            w.writerow([sec_name, SECTIONS.get(fin.sec, ("","",""))[1] if fin.sec else "Combined analysis",
                        fin.sev, fin.finding, fin.target, fin.evidence, fin.rec])
        for fin in conclusions:
            w.writerow(["Cross-Section Conclusion", "Combined analysis across multiple checks",
                        fin.sev, fin.finding, fin.target, fin.evidence, fin.rec])
    print(f"  {C.GRN}CSV → {path}{C.RST}")


# ───────────────────────────────────────────────────────────────
# Output: TXT
# ───────────────────────────────────────────────────────────────

def write_txt(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "permissions_audit_results.txt")
    lines = []
    lines.append("=" * 80)
    lines.append("ENTRA ID DEFAULT PERMISSIONS, GROUPS & DEVICES AUDIT RESULTS")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Tool version: {VERSION}")
    lines.append("=" * 80)

    current_sec = None
    for fin in all_findings:
        if fin.sec != current_sec:
            current_sec = fin.sec
            name, desc, api = SECTIONS.get(fin.sec, ("Unknown", "", ""))
            lines.append("")
            lines.append("-" * 80)
            lines.append(f"SECTION {fin.sec}: {name.upper()}")
            lines.append(f"What this checks: {desc}")
            lines.append(f"Data source: {api}")
            lines.append("-" * 80)
        lines.append("")
        lines.append(f"  [{fin.sev}] {fin.finding}")
        if fin.target:
            lines.append(f"  Affected: {fin.target}")
        if fin.evidence:
            lines.append(f"  Evidence: {fin.evidence}")
        if fin.rec:
            lines.append(f"  Recommendation: {fin.rec}")

    if conclusions:
        lines.append("")
        lines.append("=" * 80)
        lines.append("CROSS-SECTION CONCLUSIONS")
        lines.append("These findings combine evidence from multiple checks above.")
        lines.append("=" * 80)
        for fin in conclusions:
            lines.append("")
            lines.append(f"  [{fin.sev}] {fin.finding}")
            if fin.target:
                lines.append(f"  Affected: {fin.target}")
            if fin.evidence:
                lines.append(f"  Evidence: {fin.evidence}")
            if fin.rec:
                lines.append(f"  Recommendation: {fin.rec}")

    # Summary
    lines.append("")
    lines.append("=" * 80)
    lines.append("SUMMARY")
    lines.append("=" * 80)
    all_combined = all_findings + conclusions
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        cnt = sum(1 for f in all_combined if f.sev == sev)
        if cnt:
            lines.append(f"  {sev}: {cnt}")
    lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"  {C.GRN}TXT → {path}{C.RST}")


# ───────────────────────────────────────────────────────────────
# Output: Findings report
# ───────────────────────────────────────────────────────────────

def write_findings_report(all_findings, conclusions, outdir):
    path = os.path.join(outdir, "permissions_findings.txt")
    lines = []
    lines.append("=" * 80)
    lines.append("DEFAULT PERMISSIONS, GROUPS & DEVICES AUDIT - FINDINGS REPORT")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Tool version: {VERSION}")
    lines.append("This report contains findings suitable for copy-paste into a penetration test report.")
    lines.append("=" * 80)

    combined = all_findings + conclusions
    # Sort by severity, exclude INFO
    reportable = sorted(
        [f for f in combined if f.sev != "INFO"],
        key=lambda f: SEV_ORDER.get(f.sev, 99))

    if not reportable:
        lines.append("")
        lines.append("No findings at LOW severity or above. All checks returned informational results.")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"  {C.GRN}Findings → {path}{C.RST}")
        return

    # Also include LOW findings
    for i, fin in enumerate(reportable, 1):
        sec_name = SECTIONS.get(fin.sec, ("Cross-Section Conclusion",))[0] if fin.sec else "Cross-Section Conclusion"
        api_line = SECTIONS.get(fin.sec, ("", "", ""))[2] if fin.sec else "Combined analysis across multiple sections"
        title = _finding_title(fin.sec, fin.sev) if fin.sec else fin.finding[:60].rstrip(".")

        lines.append("")
        lines.append("-" * 80)
        lines.append(f"Finding {i}")
        lines.append("-" * 80)
        lines.append(f"Finding Name: {title}")
        lines.append(f"Severity: {fin.sev}")
        lines.append(f"Description: {fin.finding}")
        lines.append("")
        ev_text = fin.evidence
        if api_line and fin.sec:
            ev_text = f"Data source: {api_line}. {ev_text}"
        lines.append(f"Evidence: {ev_text}")
        lines.append("")
        if fin.target:
            lines.append(f"Affected Assets: {fin.target}")
            lines.append("")
        lines.append(f"Remediation: {fin.rec}")

    # Summary
    lines.append("")
    lines.append("=" * 80)
    lines.append("FINDINGS SUMMARY")
    lines.append("=" * 80)
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cnt = sum(1 for f in reportable if f.sev == sev)
        if cnt:
            lines.append(f"  {sev}: {cnt}")
    lines.append(f"  Total reportable findings: {len(reportable)}")
    lines.append("")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"  {C.GRN}Findings → {path}{C.RST}")


# ───────────────────────────────────────────────────────────────
# Main
# ───────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="Entra ID Default Permissions, Groups & Devices Auditor")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show API call details, response sizes, and debug info")
    ap.add_argument("-o", "--output", default=".",
                    help="Directory to write output files (default: current directory)")
    args = ap.parse_args()

    print(f"\n{C.BLD}Entra ID Default Permissions, Groups & Devices Auditor v{VERSION}{C.RST}")
    print(f"{'─' * 60}")

    # Verify az login
    try:
        who = subprocess.run(["az", "account", "show", "--query", "user.name", "-o", "tsv"],
                             capture_output=True, text=True, timeout=10)
        if who.returncode != 0:
            print(f"{C.RED}Not logged in. Run 'az login' first.{C.RST}")
            sys.exit(1)
        print(f"Authenticated as: {C.CYN}{who.stdout.strip()}{C.RST}")
    except FileNotFoundError:
        print(f"{C.RED}Azure CLI not found. Install it first.{C.RST}")
        sys.exit(1)

    # Collect data
    data = fetch_all(verbose=args.verbose)

    # Analyze
    print(f"\n{C.BLD}Running analysis...{C.RST}")
    all_findings = []
    analyzers = [a01_app_registration, a02_tenant_creation, a03_portal_restriction,
                 a04_azure_mgmt_ca, a05_user_consent, a06_admin_consent_workflow,
                 a07_group_creation, a08_sensitive_group_ownership,
                 a09_device_registration, a10_device_mfa]

    for fn in analyzers:
        results = fn(data, args.verbose)
        all_findings.extend(results)

    # Cross-section conclusions
    conclusions = compile_conclusions(all_findings, data)

    # Console output
    print(f"\n{C.BLD}{'═' * 60}{C.RST}")
    print(f"{C.BLD}RESULTS{C.RST}")
    print(f"{C.BLD}{'═' * 60}{C.RST}")

    current_sec = None
    for f in all_findings:
        if f.sec != current_sec:
            current_sec = f.sec
            name = SECTIONS[f.sec][0]
            desc = SECTIONS[f.sec][1]
            print(f"\n{C.BLD}SECTION {f.sec}: {name.upper()}{C.RST}")
            print(f"  {C.BLU}{desc}{C.RST}")
        severity_color = C.sev(f.sev)
        print(f"  [{severity_color}] {f.finding[:150]}")
        if f.target:
            print(f"    {C.ORG}Affected: {f.target[:150]}{C.RST}")

    if conclusions:
        print(f"\n{C.BLD}{'─' * 60}{C.RST}")
        print(f"{C.BLD}CROSS-SECTION CONCLUSIONS{C.RST}")
        for f in conclusions:
            severity_color = C.sev(f.sev)
            print(f"  [{severity_color}] {f.finding[:200]}")
            if f.target:
                print(f"    {C.ORG}Affected: {f.target[:150]}{C.RST}")

    # Summary
    all_combined = all_findings + conclusions
    print(f"\n{C.BLD}{'═' * 60}{C.RST}")
    print(f"{C.BLD}SUMMARY{C.RST}")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        cnt = sum(1 for f in all_combined if f.sev == sev)
        if cnt:
            print(f"  {C.sev(sev)}: {cnt}")

    # Write output files
    outdir = args.output
    os.makedirs(outdir, exist_ok=True)
    print(f"\n{C.BLD}Writing output files...{C.RST}")
    write_csv(all_findings, conclusions, outdir)
    write_txt(all_findings, conclusions, outdir)
    write_findings_report(all_findings, conclusions, outdir)
    print(f"\n{C.GRN}Done.{C.RST}\n")


if __name__ == "__main__":
    main()
