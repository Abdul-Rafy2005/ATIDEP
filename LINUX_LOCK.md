# Event Set L1 (Linux) Lock

Linux process creation test events, their SigmaHQ reference rules, the prompt and the gate code. Hashes are SHA-256 with CRLF turned into LF. Check with `python tools/lock_linux.py --verify`.

| File | SHA-256 |
| --- | --- |
| generator/techniques_linux.py | 5f12bb5bdad01ebea74edf63c71e1eade66fd56ef4e057e976b08679c2d988ff |
| validator/gate_linux.py | 7476770b43ad61a56c03f5de4842c707f2a59da3615e390b968b40a4404ea98c |
| validator/event_match.py | c43be84aa78eba95f01e8dc7e0cfaa3b12abe7d74116c0a0b132642536c3e4ef |
| llm/prompts/linux_v1.py | 00a3b500a409ab895507ca3a1cb806bb0088a6b9ccc648c2d3a01f4462577131 |
| data/sigmahq_rules_linux/proc_creation_lnx_auditctl_clear_rules.yml | bf942fef7eec23e049a134ef668ef415cf21bc2bd36113e8edc069179767b3cd |
| data/sigmahq_rules_linux/proc_creation_lnx_chattr_immutable_removal.yml | 3fbd0d310cba0f7fbfb0d1ca241d20bb8c8f5f43799c45723830f9aa8fb320f4 |
| data/sigmahq_rules_linux/proc_creation_lnx_clear_syslog.yml | e291c68ed6fc6fb1d6629e5ed48849c935c92acca53c9e51980cda1756e6ccff |
| data/sigmahq_rules_linux/proc_creation_lnx_cp_passwd_or_shadow_tmp.yml | fdf0a32b9104b4261a2be24e633c0a758095b0831da02cb0b0c927caa7776aff |
| data/sigmahq_rules_linux/proc_creation_lnx_disable_ufw.yml | 66dfe995bfa6b4bf86f75bcca3080dccc213a0e1271ff157cb2fb60e41837e6a |
| data/sigmahq_rules_linux/proc_creation_lnx_netcat_reverse_shell.yml | e18828e6eefc865a7cd2349fa6f4240cd15cc78ab0d40866341580a935a9513d |
| data/sigmahq_rules_linux/proc_creation_lnx_python_pty_spawn.yml | f8ca2969f6533d2e72469d839418988d9503cf4a78627eeb568ac88e60120792 |
| data/sigmahq_rules_linux/proc_creation_lnx_schedule_task_job_cron.yml | f5e630f32a2d9793bde25c9a00370a593e622a7ef639b4ea0e282a5befea26a2 |
| data/sigmahq_rules_linux/proc_creation_lnx_setgid_setuid.yml | 35a84705cc67f7a1c545d9d1880030934e49cbb6a8b8ecc58722b443efa12c9f |
| data/sigmahq_rules_linux/proc_creation_lnx_susp_curl_fileupload.yml | d4e05d83b666d4ee1066ac434304d8cca6963898ca6ac0731d5ec929a8589a1a |
| data/sigmahq_rules_linux/proc_creation_lnx_susp_history_delete.yml | 9c3bf79206f58ad03d1725eb3bea479980b9e36c6cac6debc2623dd77b99833b |
| data/sigmahq_rules_linux/proc_creation_lnx_wget_download_suspicious_directory.yml | 14737602c969f85f54f67c52398b37bbada647dc8509bf1e268bedfc5db946ca |
