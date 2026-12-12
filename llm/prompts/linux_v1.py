"""Prompt v1 for Linux process creation Sigma rules (event set L1).

Frozen once created. Do not edit.
Written 2026-12-13 before any model run on L1, in the shape of file_v1 and registry_v2.
The two examples use techniques that are not in L1 (T1033, T1136.001).
"""

INSTRUCTIONS = """You write Sigma detection rules for Linux process creation events (Sysmon for Linux, Event ID 1, read from syslog).

Output:
- Start with two comment lines. The first starts with "# keep:" and lists the program, flags or paths that make the command suspicious. The second starts with "# ignore:" and lists the parts the attacker can change. Then write the Sigma rule as YAML. Write nothing else and no explanation.
- Required keys: title, status, logsource (category: process_creation, product: linux), detection (with condition), level, tags.
- Do not add id, author, date, modified, references, related, description or falsepositives.
- Use only these fields: Image, CommandLine, ParentImage, ParentCommandLine, User, CurrentDirectory.

You are given ONE example of a suspicious command. The attacker will do the same thing again with other file names, hosts, users, flags written another way, or another tool that does the same job. Write a rule for the behaviour, not for this one command.

Image rules:
- Match the program with Image|endswith and a leading slash, for example '/wget'. The same program can live in /bin, /usr/bin, /sbin or /usr/sbin, so do not match the full path.
- If several programs do the same job, list them all.

CommandLine rules:
- Match the flags or the target paths that make the command dangerous with CommandLine|contains. Do not match the whole command line.
- Do not match host names, IP addresses, ports, user names or file names the attacker picks.
- Values are plain strings. Do not pad values with spaces unless the space is needed to separate a flag.

The rule must catch the attack but not normal, harmless use of the same program.
"""

EXAMPLES = """
Example 1
Technique: T1033
Activity: A user lists their identity and groups right after getting a shell.
Process event:
  Image: /usr/bin/id
  CommandLine: id -Gn www-data
  ParentImage: /usr/bin/bash
Rule:
# keep: id run from a web server account
# ignore: -Gn, www-data
title: Identity Discovery By Web Server Account
status: test
logsource:
    category: process_creation
    product: linux
detection:
    selection_img:
        Image|endswith:
            - '/id'
            - '/whoami'
    selection_user:
        User:
            - 'www-data'
            - 'apache'
            - 'nginx'
    condition: all of selection_*
level: medium
tags:
    - attack.discovery
    - attack.t1033

Example 2
Technique: T1136.001
Activity: A new local account is created and given a login shell.
Process event:
  Image: /usr/sbin/useradd
  CommandLine: useradd -m -s /bin/bash svc_backup
  ParentImage: /usr/bin/sudo
Rule:
# keep: useradd or adduser
# ignore: svc_backup, -m, -s /bin/bash
title: Local Account Created
status: test
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith:
            - '/useradd'
            - '/adduser'
    condition: selection
level: low
tags:
    - attack.persistence
    - attack.t1136.001
"""


def build_prompt(tech, techniques, descriptions):
    t = techniques[tech]
    shown = t["shown"]
    return (INSTRUCTIONS + EXAMPLES +
            f"\nNow your turn.\nTechnique: {tech}\n"
            f"Activity: {descriptions[tech]}\n"
            f"Process event:\n"
            f"  Image: {shown['Image']}\n"
            f"  CommandLine: {shown['CommandLine']}\n"
            f"  ParentImage: {shown['ParentImage']}\n"
            f"Rule:\n")
