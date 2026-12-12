# Event Set E1 Lock

Registry and file test events, their SigmaHQ reference rules, the prompts and the gate code. Hashes are SHA-256 with CRLF turned into LF. Check with `python tools/lock_events.py --verify`.

| File | SHA-256 |
| --- | --- |
| generator/techniques_events.py | 08d45535563fcd6fd108477254548dd38d21b4999d59aade2db2189d0d9ebdda |
| validator/gate_events.py | a0e417055cc9bf26a00de01fb46379a657daa1c6674e91039fca1f435aa0d175 |
| validator/event_match.py | c43be84aa78eba95f01e8dc7e0cfaa3b12abe7d74116c0a0b132642536c3e4ef |
| llm/prompts/registry_v2.py | 96b5cfd153cce8c2b98204dc64eb79008e6c195f882765972e882a696d4094cf |
| llm/prompts/file_v1.py | eb1590b3434e403b3719a2a0143ade85a2464234904eed163e1ee4839a624435 |
| data/sigmahq_rules_events/file_event_win_creation_system_file.yml | 793f57096aa1fd9697241d7a734340d4bffc83e033ffb3409f596d1a403f2688 |
| data/sigmahq_rules_events/file_event_win_powershell_drop_binary_or_script.yml | 32af38e27fefd78f93209afbbad0f98e08c668cedd1e2a8f67a80bf1bfc41dd6 |
| data/sigmahq_rules_events/file_event_win_susp_double_extension.yml | ba6cbb880d63b20a01f82c9320e0396c697c9d112e1f288e7d3d63b6c7bf89f6 |
| data/sigmahq_rules_events/file_event_win_susp_startup_folder_persistence.yml | f9dae1cc14c5541b5512559e278c56d4b36ae288b263741ba694b316c814ebd8 |
| data/sigmahq_rules_events/file_event_win_susp_task_write.yml | 82313978dcef20037a0f1e73de4567ef1033de014c6557dbb22f60e64407f1a9 |
| data/sigmahq_rules_events/registry_set_asep_reg_keys_modification_session_manager.yml | 58e7e52ddba46e3c3296a6e4ee0fade182df57a8e3f2528647bea95397f181f7 |
| data/sigmahq_rules_events/registry_set_disable_defender_firewall.yml | c1f58cf72b157d6d538caf5bf6a7ef77291f6c6603373d9bc8200dcf22a227c7 |
| data/sigmahq_rules_events/registry_set_hidden_extention.yml | 8b126b3f1962e91a6314b000c8c92e9d2bc2b0c6a41816d194444f15e2b45b1b |
| data/sigmahq_rules_events/registry_set_netsh_helper_dll_potential_persistence.yml | dd2807303c62897f3ce1b9914bbba7dadedb798682736858daf110acea106a11 |
| data/sigmahq_rules_events/registry_set_persistence_com_hijacking_builtin.yml | d34289aa7fd82d399e236022c81298e8903e23935220d0b2ac8dbdc3b23958a3 |
| data/sigmahq_rules_events/registry_set_persistence_logon_scripts_userinitmprlogonscript.yml | 28c8b5e8fd3c0237fd18e74202628c9ad7363a4dc2599267a7f43676cc4fc615 |
| data/sigmahq_rules_events/registry_set_susp_run_key_img_folder.yml | f289e4777ca4a8f754efc26f9775df9358c8262011bc5327bbb4b21302cf82bc |
| data/sigmahq_rules_events/registry_set_susp_shell_open_keys_modification_patterns.yml | 6779ebe84b1630cc5a497f7723cc697d69ffca282bd24b7d7ba80f1b5025b05c |
| data/sigmahq_rules_events/registry_set_windows_defender_tamper.yml | 922b1b39aa040b708b31c220f04f2e7c7e701a686193dc51cf36c628c6213286 |
