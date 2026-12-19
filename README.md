<h1 align="center">TRACED</h1>

<p align="center">
  <b>Trust-Aware Clustering and Dynamic Role Management for Secure Edge Systems</b><br>
  Secure, Trusted, and Assured Microelectronics (STAM) Center · Arizona State University
</p>

> **Paper and repository.** The TRACED paper (IEEE/ACS AICCSA 2025, see [Paper and citation](#paper-and-citation))
> evaluates the protocol **in simulation only**. This repository is the **real-hardware implementation**:
> bare-metal firmware running on 20 Digilent Zedboards, real computations, real packets on a real
> Ethernet network, and every experiment measured on the boards. The numbers in this repository come from
> the hardware runs, not from the simulator.

This implementation keeps the ideas of the TRACED paper:
- challenge-response;
- a behaviour value b per round;
- trust as an exponential moving average;
- exclusion after bad rounds;
- coordinators that run clusters of workers.

It removes everything the simulator left to a central referee or to a random draw. Every check is
made by other nodes of the protocol, on real computations, with real packets on a real network. The PC
only starts the runs and records the signed LOG lines of the boards.

Principles of the work (specification, sec. 1):
- **Nothing invented.** No time, threshold or performance value is written without a source: either
  the TRACED paper or a measurement on the Zedboards.
- **Nothing simulated in the outcome.** An answer is wrong because the computation was not made, and
  a heartbeat is lost because the packet did not arrive.
- **Every threshold is a parameter**, sent in a signed PARAMS message before each run.
- **Every development choice is recorded** with its reason in [`DECISIONS.md`](DECISIONS.md).

---

## Contents

1. [Hardware and network](#hardware-and-network)
2. [The protocol in short](#the-protocol-in-short)
3. [Repository layout](#repository-layout)
4. [Requirements](#requirements)
5. [Build and deploy the firmware](#build-and-deploy-the-firmware)
6. [Run the experiments](#run-the-experiments)
7. [Results on the real cluster](#results-on-the-real-cluster)
8. [Known limits](#known-limits)
9. [Keys and security of the repository](#keys-and-security-of-the-repository)
10. [Sharing the cluster with other projects](#sharing-the-cluster-with-other-projects)
11. [Paper and citation](#paper-and-citation)
12. [Rights](#rights)

---

## Hardware and network

| Element | Value |
|---|---|
| Protocol boards | 20 Digilent Zedboards (Zynq-7000, dual-core ARM Cortex-A9 at 666.67 MHz): 13, 15-22, 24-34 |
| Extra boards | 35 joins late (JOIN_REQ); 36 is a spare; one attacker asks for a second ID with a second key |
| Firmware | bare-metal C, lwIP 2.0.2 raw API (UDP only), Xilinx SDK 2018.3, built at -O2 |
| Crypto | Ed25519 signatures (Monocypher 4.0.2), SHA-256 and HMAC-SHA-256 in `firmware/src/sha256.c`; TweetNaCl only in the measurement firmware, for comparison |
| Network | one Gigabit switch, boards at 10.0.0.<DIP switch>, head node at 10.0.0.254 |
| Head node | Python 3.6 + PyNaCl: sends PARAMS/START, receives and verifies the LOG lines, writes the reports |

The 20 boards are split into three **classes**. Each class is set at runtime by the PC through the
CPU clock divider and the Ethernet speed (decision 5c):

| Class | Boards | CPU clock | Ethernet |
|---|---|---|---|
| strong | 13, 15-21 | /2 | 1000 Mb/s |
| medium | 22, 24-30 | /4 | 100 Mb/s |
| weak | 31-34 | /8 | 10 Mb/s |

## The protocol in short

The full description is in the deployment specification, [`docs/TRACED_specification.md`](docs/TRACED_specification.md)
(its section numbers are quoted as "spec" or "sec."; its Appendix A describes the system as built), and in
[`DECISIONS.md`](DECISIONS.md) (every decision, with the measurement behind each one).

- **Identity (sec. 4).** One Ed25519 key pair per node. A node source (IP and MAC) can hold only one
  ID; a second ID from the same source gets the source banned.
- **Admission (round 0).** A public announcement. Every node measures the newcomer by itself: echo
  round trip, challenge time, transfer rate.
- **Rounds 1-5, all against all.** Every node challenges every other node with real computations on
  data generated from a seed: SHA-256 chains, sorting, matrix-vector products and others (5 kinds).
  The node checks every answer, and computes b, trust and capability itself.
- **Election (round 5).** 4 coordinators are drawn by a public rule (class, trust, then a SHA-256
  ticket), and the boards are split into 4 clusters. Every board computes the same election list.
- **Work rounds.** Coordinators hand out tasks. Every task is computed by two workers, and the pair is
  chosen by a hash rule, not by the coordinator. A wrong answer is proven with signed messages.
  Coordinators check each other in a signed SYNC. Trust follows the round outcome, and nodes with too
  many bad rounds are excluded.
- **Faults.** Dead coordinator, failed worker, node that comes back, late join: all handled by the
  protocol and tested on the boards. The faults were provoked with JTAG stops, PHY power-down and
  power switches.
- **Attackers (sec. 15).**
  - Phase 1, simple attackers: sabotage, freeloading, delay, on-off.
  - Phase 2, smart attackers: under-performing, on-off at the window edge, slander, collusion,
    delay at the limit, lying about the self-report, replay.
  - Phase 3, countermeasures:

    | Countermeasure | Id |
    |---|---|
    | negative rounds in a sliding window (4 of 10) | P6-21 |
    | cross-cluster audit of every accusation | P6-23 |
    | self-report check in the audit | P6-23 bis |
    | paired challenge: 1 paired task in 4 is computed by the coordinator too | P6-24 |
    | slowness limit relative to the measured CPU of each board | P6-25 and P6-25 bis |

## Repository layout

```
DECISIONS.md            every development decision, with date, options, choice, reason and data
docs/TRACED_specification.md   the deployment specification, with the system as built (Appendix A)
reports/                report of experiment phase 2 (PDF)
firmware/
  src/                  node firmware (protocol, messages, keys, work, measurements, hardware setup)
  hw/                   hardware platform copied from the lab base project (system.hdf, bitstream, ps7_init)
  third_party/          Monocypher 4.0.2 and TweetNaCl, as downloaded from their official sites
  build.tcl             xsct build: hardware platform -> BSP (lwIP + TRACED patches) -> traced_node.elf
  BSP_PATCHES.md        the lwIP / Xilinx driver patches applied by build.tcl, with the measurement behind each
  deploy.sh, deploy.tcl JTAG deploy of the ELF + the key blob of each board (board allow-list inside)
  fault.tcl             fault injection over JTAG (CPU stop, PHY power-down)
  releases/             the exact ELF used by each experiment series (names in DECISIONS.md)
pc/
  params.json           every parameter the boards use, with its source
  run_p2.py             one run: PARAMS + START, admission, rounds 1-5, election, work rounds, report
  run_p4.py             work-round report (called by run_p2.py)
  p6_experiments.py     experiment series (honest runs + attack runs), tables
  p6metrics.py          offensive metrics of a run (spec 15.5)
  audit_stats.py        audit requests, verdicts and test times of a run
  logrx.py              receives, verifies and decodes the signed LOG lines
  rebuild_logs.py       rebuilds measurements/<run>/logs.json from raw_logs.bin
  keys.py               generates the key pairs and the per-board key blobs (into keys/, not published)
  ...                   measurement and test drivers of the single development steps
tracedplus/, tests/     first PC-side model of the messages, work and trust (step 1) and its tests
keys/public.json        public keys of the nodes (needed to verify the LOG signatures)
measurements/           every run: summary.txt, CSV tables, raw_logs.bin, p6_truth.json, series_log.txt
runs/                   the PARAMS of every run (params.json + the signed params.bin)
```

**About `logs.json`.** To keep the repository small, `logs.json` is kept only for the 86 runs where
it cannot be rebuilt identically: older runs (2026-12-11..15) decoded with earlier versions of
`logrx.py`, or runs without `raw_logs.bin`. For every other run, rebuild it before using the analysis
scripts:

```
env/bin/python pc/rebuild_logs.py            # every run that has raw_logs.bin and no logs.json
```

The rebuilt file is byte-for-byte identical to the original (checked on all 275 runs).

## Requirements

- Xilinx SDK 2018.3 (`xsct`, `hw_server`) and the JTAG cables of the boards.
- Python 3.6 with the packages in [`requirements.txt`](requirements.txt):
  ```
  python3 -m venv env && env/bin/pip install -r requirements.txt
  ```
- The boards on one Ethernet switch with the head node at 10.0.0.254 (addresses in `pc/params.json`).

## Build and deploy the firmware

From the repository root:
```
(cd firmware && xsct build.tcl > build.log)    # -> firmware/ws/traced_node/Release/traced_node.elf
env/bin/python pc/keys.py generate 0 13 15 16 17 18 19 20 21 22 24 25 26 27 28 29 30 31 32 33 34 35 36 200
                                               # once: your own key pairs (0 = head node, 200 = second-ID attacker)
env/bin/python pc/keys.py blobs                # one key blob per board, into keys/ (private)
env/bin/python pc/keys.py blob2 30 200         # only for the second-ID attacker runs
firmware/deploy.sh firmware/ws/traced_node/Release/traced_node.elf 13 15 16   # JTAG: ELF + key blob, ~20 s per board
```

The scripts call Xilinx tools from `/opt/Xilinx/Vivado/2018.3/bin/` (`firmware/deploy.sh`,
`pc/run_p2.py`, `pc/msgtest.py`); change that path if your installation is elsewhere. `keys.py generate` refuses an ID that is already in
`keys/public.json`: keep the published file aside (it is the one that verifies the recorded LOG
signatures) and start from an empty `keys/` folder.

`deploy.tcl` accepts only the boards in its allow-list. On a shared cluster, check it before you use
it.

## Run the experiments

One run, honest:
```
env/bin/python pc/run_p2.py --op-rounds 30 --draw-seed 1
```

Experiment series in the **final configuration** (all countermeasures). The defaults in `params.json`
leave the phase-3 countermeasures off; they are switched on per run:
```
P="--param neg_exclude=4 --param phase3_audit=1 --param phase3_pair_challenge=1 --param slow_factor=2500"
env/bin/python -u pc/p6_experiments.py 2 --honest 2 $P                   # phase 2: 7 types x 5 runs
env/bin/python -u pc/p6_experiments.py 1 --honest 0 --runs 5 --first-seed 1 $P   # phase 1
env/bin/python pc/audit_stats.py measurements/<run>                      # audits of one run
```
`slow_test_factor` (1750) is already the default in `params.json`. Runs are reproducible from their
seeds: draw seed = attack seed = first seed + i.

## Results on the real cluster

Final configuration: firmware [`firmware/releases/traced_node_20261217_1151_p6-25b.elf`](firmware/releases),
`neg_exclude=4`, `phase3_audit=1`, `phase3_pair_challenge=1`, `slow_factor=2500`, `slow_test_factor=1750`.
20 boards, 30 work rounds per run, seeds 1-5. Series:
- `measurements/20261217_133231_p6_phase2`;
- `measurements/20261217_173643_p6_phase2`;
- phase 1 seeds 1-4: `measurements/20261217_142546_p4_attack` .. `20261217_144010_p4_attack`, log in
  `measurements/20261217_144705_p6_phase1/series_log_seeds1-4.txt`;
- phase 1 seed 5: `measurements/20261217_144705_p6_phase1`.

| Attacker | Excluded, with countermeasures | Without countermeasures (series of 2026-12-15) |
|---|---|---|
| sabotage | 7/7 (after 6 attacked rounds) | excluded |
| freeloading | 6/6 | excluded |
| delay | 7/7 | excluded |
| on-off (phase 1) | elected coordinator 4 times in 10 draws, never demoted, but 0 honest workers excluded by them | 26 honest workers excluded by on-off coordinators |
| under-performing | 20/20 (round 14) | 0/20 |
| on-off at the window edge | 20/20 (round 11) | 0/20 |
| liar (self-report) | 20/20 (round 19), 80 of 80 lies caught | 0/20 |
| collusion (pairs) | 20/20, 71 wrong tasks accepted before the catch | 0/20, 637 of 637 wrong tasks accepted |
| delay at the limit | 20/20 (round 11) | 0/20 |
| slander | victims excluded 0/5 (all audits passed) | victims excluded 5/5 |
| replay | 0/20 excluded, harmless: 11060 copies, all dropped, 0 negative rounds | the same |
| second ID | banned by 19 boards in 5/5 runs | the same |

**Honest workers excluded: 0** in every run of the final configuration (2 honest-only runs + all attack
runs).

Margin of the honest workers in the direct test of the audit (85 tests, all passed): at most 0.66 (strong),
0.64 (medium) and 0.71 (weak) of the limit.

## Known limits

All measured, and all detailed in `DECISIONS.md`:
- A liar that lies only to its own coordinator is caught by the audit self-report, but only after an
  accusation (round 19).
- Collusion: wrong tasks are accepted until the pair is caught by a paired challenge (71 in 20 pairs).
- Slowness: an attacker can stay up to 2.5x slower in the rounds and 1.75x in the direct test without
  being excluded, as with any fixed factor.
- The paired challenge is made only within a cluster.
- Phase-1 on-off coordinators are not demoted. Their accusations go through the cross-cluster audit,
  so they exclude no honest worker.

## Keys and security of the repository

The private keys of the boards (`keys/node_<id>.seed`, `keys/blob_<id>*.bin`) are **not** in this
repository, and `.gitignore` keeps them out. To run the system you generate your own with
`pc/keys.py`. Only `keys/public.json` is published, so that the signatures of the recorded LOG lines can
be verified.

## Sharing the cluster with other projects

The cluster is shared with other projects. TRACED uses only the boards in the allow-list of
`firmware/deploy.tcl` and the ports from 41000 up. It never restarts the shared `hw_server`, and it
runs no flood tests while others are working.

### Note on the name

During development the hardware implementation was called TRACED+. That name is still used in a few
identifiers that are part of the measured system and were left unchanged on purpose: the packet magic
`T+`, the signed key-check text `"TRACED+ key check"`, the messages printed by the firmware and the
deploy scripts, the BSP patch markers in `firmware/build.tcl`, the Python package `tracedplus/`, and
the run records in `measurements/` and `runs/`.

---

## Paper and citation

**TRACED: Trust-Aware Clustering and Dynamic Role Management for Secure Edge Systems**
Luigi Mastromauro, Muslum Ozgur Ozmen, Michel Kinsy
Secure, Trusted, and Assured Microelectronics (STAM) Center, Arizona State University
2025 IEEE/ACS 22nd International Conference on Computer Systems and Applications (AICCSA), Doha, Qatar, pp. 1-8.
DOI: [10.1109/AICCSA66935.2025.11315363](https://doi.org/10.1109/AICCSA66935.2025.11315363) ·
[IEEE Xplore](https://ieeexplore.ieee.org/document/11315363)

**The paper is the simulated part of the work; the work in this repository is on real hardware.**
The paper presents TRACED and evaluates it in simulation. Everything published here (firmware, PC
scripts, parameters, decisions and measurements) is the implementation of TRACED on 20 real Zedboards and
the experiments run on them: no result in this repository comes from the simulator.

Where the hardware implementation departs from the paper or from the simulator (for example, no central
referee and no random draw of outcomes), the change and its reason are recorded in
[`DECISIONS.md`](DECISIONS.md).

```bibtex
@inproceedings{mastromauro_traced,
  title     = {{TRACED}: Trust-Aware Clustering and Dynamic Role Management for Secure Edge Systems},
  author    = {Mastromauro, Luigi and Ozmen, Muslum Ozgur and Kinsy, Michel},
  booktitle = {2025 IEEE/ACS 22nd International Conference on Computer Systems and Applications (AICCSA)},
  pages     = {1--8},
  year      = {2025},
  doi       = {10.1109/AICCSA66935.2025.11315363}
}
```

---

## Rights

© Secure, Trusted, and Assured Microelectronics (**STAM**) **Center**, School of Computing and
Augmented Intelligence, **Arizona State University**,
699 S Mill Ave (BYENG), Suite 395, Tempe, AZ 85281, USA. **All rights reserved.**

TRACED was developed at the STAM Center, which made the project possible. See [`LICENSE`](LICENSE).
Third-party components (Xilinx/AMD hardware platform and generated files, Monocypher, TweetNaCl,
Python packages) keep their own licenses.
