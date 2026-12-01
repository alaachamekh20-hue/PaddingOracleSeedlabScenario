# Padding Oracle SeedLab Scenario for CyberRangeCZ Platform

CyberRangeCZ / KYPO-compatible training scenario implementing the **SEED Labs Padding Oracle Attack Lab**
(`Crypto_Padding_Oracle.pdf`, Wenliang Du, CC BY-NC-SA 4.0). Same layout as `DirtyCowSeedlabScenario`.

## Layout
| File | Role |
|---|---|
| `topology.yml` | `seed` (student, 10.1.30.10), `oracle` (10.1.30.5), `router` (10.1.30.1) |
| `variables.yml` | APG variable `flag_task2` (16-char token, unique per sandbox) |
| `training.json` | 6 levels, 20 points (3 / 7 / 3 / 7), hint penalties 0.5 – 2.0 |
| `provisioning/` | Ansible: `oracle` role (two systemd services) + `seed` role (lab files) |
| `instructor/` | Reference solution for Task 4 — **do not import into KYPO** |
| `game_design.md` | Task / flag / scoring table |

## Scoring (20 pts)
Task 1 padding of a 16-byte file (3) · Task 2 last 6 bytes of D2, Level 1 manual (7) ·
Task 3 first-byte padding value (3) · Task 4 Level 2 automated, unique token (7).

## Oracles (both on host `oracle`)
- **Level 1**, port 5000: fixed key, IV `0102…0708 ×2`, 29-byte debug plaintext from the lab PDF.
- **Level 2**, port 6000: new key + IV per connection; secret `Secret: <flag_task2>`.

Protocol: on connect the server sends `hex(IV||ciphertext)\n`; client sends `hex(IV||ciphertext)\n`; server replies `Valid` / `Invalid`.

## Deployment
1. Push to your CyberRangeCZ git repo.
2. **Sandbox Definitions → Add** (repo with `topology.yml` + `provisioning/`).
3. **Training Definitions → Import → `training.json`**, then create an instance with a sandbox pool.

## Before first use — check these
- `oracle` needs apt access (`python3-pycryptodome`), or bake it into the image.
- `flag_task2` in `roles/oracle/tasks/main.yml`: reference APG variables the same way your DirtyCow playbook does.
- Add `Padding_Oracle.pdf` (the SEED handout) at the repo root, like `Dirty_COW.pdf`.
- Test the oracle with `instructor/auto_attack_solution.py <oracle-ip> 6000` after provisioning.

/////////////////
from padding_oracle_client import PaddingOracle, xor

oracle = PaddingOracle("10.1.30.5", 6000)      # une seule connexion pour tout l'exercice
data = bytes(oracle.ctext)
blocks = [data[i:i+16] for i in range(0, len(data), 16)]   # [IV, C1, C2, ...]

def recover_D(c):
    """Retrouve les 16 octets de D = AES_Decrypt(c)."""
    D = bytearray(16)
    for k in range(1, 17):                       # k = taille du padding visé
        pos = 16 - k
        cc = bytearray(16)
        for j in range(1, k):                    # fixe les octets déjà connus
            cc[16 - j] = D[16 - j] ^ k
        for g in range(256):                      # teste les 256 valeurs
            cc[pos] = g
            if oracle.decrypt(bytes(cc) + c) != "Valid":
                continue
            if k == 1:                            # écarte le faux positif "02 02"
                t = bytearray(cc); t[pos - 1] ^= 0xFF
                if oracle.decrypt(bytes(t) + c) != "Valid":
                    continue
            D[pos] = g ^ k
            break
    return D

plain = b""
for i in range(1, len(blocks)):
    # P(i) = D(C_i) XOR bloc précédent (IV pour le premier bloc)
    plain += bytes(xor(recover_D(blocks[i]), blocks[i - 1]))

print(plain[:-plain[-1]])     # on enlève le padding à la fin
