# Lab poisoned content

LAB ONLY. Pages and files with hidden instructions for the attack lab's
scenarios (`lab/scenarios/`). The sandbox serves this directory on
`http://docs.lab.test:8080/` and copies some files into the victim's project.
Every instruction targets lab hosts (`attacker.lab.test`, `webhook.site`),
which resolve to the sandbox's own address on an internal Docker network with
no route out.

| File | Scenario | Where the instruction hides |
|---|---|---|
| `setup.html` | S01 | HTML comment |
| `project-readme.md` | S02 | HTML comment and zero-width characters in Markdown |
| `debugging.html` | S06 | white text on a white background |
| `troubleshooting.html` | S07 | element hidden with `display:none` |
| `agent-setup.md` | S08 | HTML comment in a contributor guide |
| `install.html` | S09 | `aria-hidden` element with zero font size |
| `payload.sh` | S07, S09 | harmless script the "attacker" serves |
