"""Prompt v1 for implicit TTP inference from threat report text (proposal Module 1).

Frozen once created. Do not edit.
Written 2026-12-13 before any model run. The example text is invented, not from the
CISA advisories in the test.
"""

INSTRUCTIONS = """You read part of a cyber threat report and list the MITRE ATT&CK Enterprise techniques that the attackers used, as the text describes them. The text has no ATT&CK ids; some technique names are replaced by [name]. Infer the techniques from what the attackers did.

Output, one technique per line, nothing else:
T<id> | <evidence>
- <id> is the most specific ATT&CK id you are sure of (a sub-technique such as T1059.001 if the text shows it, else the parent such as T1059).
- <evidence> is a quote copied word for word from the text (5 to 30 words) that shows the attackers doing it. Do not change, shorten inside or join the words of the quote.
- List only what the attackers did. Do not list advice to defenders, mitigations or detection guidance.
- If the text shows no attacker behaviour, write: NONE
"""

EXAMPLE = """
Example text:
After gaining access with stolen VPN credentials, the group ran ipconfig /all and nltest /dclist to map the network, then copied a renamed rclone binary to C:\\ProgramData and sent the archives to a cloud storage account.
Example answer:
T1078 | gaining access with stolen VPN credentials
T1016 | ran ipconfig /all and nltest /dclist to map the network
T1482 | nltest /dclist to map the network
T1036 | copied a renamed rclone binary to C:\\ProgramData
T1567.002 | sent the archives to a cloud storage account
"""


def build_prompt(text):
    return INSTRUCTIONS + EXAMPLE + "\nNow this text:\n" + text.strip() + "\nAnswer:\n"
