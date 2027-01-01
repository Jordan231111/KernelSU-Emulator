"""Read the live policy with Linux python3-setools; no policy modifications."""

import hashlib
import json
import sys
from pathlib import Path

import setools


def audit(path):
    policy = setools.SELinuxPolicy(path)
    present = {str(t): bool(t.ispermissive) for t in policy.types()}
    # MuMu's /sys/fs/selinux/initial_contexts/security is u:object_r:kernel:s0.
    # The security-class rules on ksu_file are not the security server's SID.
    forbidden = [
        str(rule)
        for rule in setools.TERuleQuery(
            policy,
            ruletype=["allow"],
            source="system_app",
            target="kernel",
            tclass=["security"],
            perms=["setenforce", "load_policy"],
        ).results()
    ]
    transitions = {}
    ordinary_private_writes = {}
    mutation = ["write", "append", "create", "unlink", "rename", "add_name", "remove_name", "rmdir", "setattr"]
    for domain in (
        "untrusted_app",
        "untrusted_app_25",
        "untrusted_app_27",
        "untrusted_app_29",
        "untrusted_app_30",
        "app_zygote",
        "isolated_app",
    ):
        if domain in present:
            transitions[domain] = [
                str(rule)
                for rule in setools.TERuleQuery(
                    policy,
                    ruletype=["allow"],
                    source=domain,
                    target="mumu_shared_setup",
                    tclass=["process"],
                    perms=["transition", "dyntransition"],
                ).results()
            ]
            ordinary_private_writes[domain] = [str(rule) for rule in setools.TERuleQuery(
                policy, ruletype=["allow"], source=domain, target="mumu_private_shared_file",
                tclass=["file", "dir"], perms=mutation).results()]
    public_writes = [str(rule) for rule in setools.TERuleQuery(
        policy, ruletype=["allow"], source="system_app", target="mumu_shared_file",
        tclass=["file", "dir"], perms=mutation).results()]
    private_writes = [str(rule) for rule in setools.TERuleQuery(
        policy, ruletype=["allow"], source="system_app", target="mumu_private_shared_file",
        tclass=["file", "dir"], perms=mutation).results()]
    result = {
        "policy_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
        "security_server_type": "kernel",
        "system_app_forbidden_security_rules": forbidden,
        "ordinary_transition_rules": transitions,
        "shared_setup_permissive": present.get("mumu_shared_setup"),
        "system_app_public_share_mutations": public_writes,
        "system_app_private_share_mutations": private_writes,
        "ordinary_private_share_mutations": ordinary_private_writes,
    }
    result["passed"] = (
        not forbidden
        and bool(transitions)
        and not any(transitions.values())
        and (result["shared_setup_permissive"] is False)
        and not public_writes and bool(private_writes)
        and not any(ordinary_private_writes.values())
    )
    if not result["passed"]:
        raise ValueError(json.dumps(result))
    return result


if __name__ == "__main__":
    print(json.dumps(audit(sys.argv[1]), indent=2))
