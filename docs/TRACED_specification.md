# TRACED: complete specification for the deployment

Luigi Mastromauro · December 9, 2026

Sections 16-18 (parameter list, open points, change log) are kept outside this document:
- the parameter list is [`pc/params.json`](../pc/params.json) (decision 8e);
- the change log is [`DECISIONS.md`](../DECISIONS.md), which records every point decided during the
  deployment.

**Appendix A** describes, section by section, the system as it was built and measured on the 20
Zedboards, with the decision ids.

---

## 1. Purpose and principles

This deployment is the version of TRACED that runs on 20 real Zedboards. It keeps the ideas of the
paper:
- challenge-response;
- behaviour b;
- trust as an exponential moving average;
- exclusion after consecutive bad rounds;
- cluster coordinators.

It removes everything that in the simulator was decided by a central referee or by a random number.

This document collects every decision taken so far and every point still open. The document
"Protocol Workflow" is its short version, and the "workflow" page is the illustrated version. Neither
is included in this repository.

**Non-negotiable principles**

1. **Nothing invented.** No performance, time or threshold value is written without a source. Either it
   comes from the TRACED paper (and this is said), or it is measured on the Zedboards. Until it is
   measured, it stays written as "to be measured".
2. **Nothing simulated in the outcome.** An answer is right or wrong because the computation was done
   or not done, never because a die decided it. A heartbeat is lost because the packet did not arrive,
   never because of a probability `hb_loss`.
3. **Real computations, not toys.** Every task and every challenge is a real operation on data
   generated on the spot (SHA-256, sorting, matrix-vector product, ...), never `1+1`.
4. **No central referee.** Every check is made by other nodes of the protocol. The PC only records.
5. **Whoever checks measures by itself.** No node has to trust a value published by another one: the
   judge recomputes or times results, times and capability itself.
6. **All thresholds are parameters.** They are changed with the PARAMS message before each run,
   without reprogramming the boards.
7. **Everything can be revised.** Any choice of this document can be changed during the development if
   measurements or tests require it; the changes are recorded in section 18.

**What may be random.** Two things may be random:
- the input data of tasks and challenges, because they are the input of the computation, not its
  result;
- if we decide so, the strategic choices of the attackers (section 15).

In both cases the pseudo-random generator starts from a seed sent by the PC, so every run can be
repeated.

## 2. Hardware and network setup

| Element | Decision | Status |
|---|---|---|
| Protocol boards | 20 Zedboards (Zynq-7000: dual-core ARM Cortex-A9 + FPGA) | decided |
| Extra boards | 1 board asking for a second ID (attack) and 1 node joining later: about 22 boards in all out of the 35 available | decided |
| Other hardware | no Raspberry Pi: Zedboards only | decided |
| Firmware | bare-metal C, reusing the UDP stack already written for FLAVIUM | decided; to be checked when we see the code |
| Physical network | all boards on the same Ethernet switch | decided |
| Logical topology | 4 star clusters (1 coordinator + 4 workers). It is only logical: physically, every board reaches every other one | decided |
| Routing | no multi-hop routing: declared assumption (wired network) | decided |
| PC logger | connected to the same switch, listens on a separate UDP port, does not take part in the protocol | decided |
| Role of the PC | sends PARAMS and the start signal, receives the LOGs, knows the ground truth (who is an attacker and what it does) | decided |

**Board classes.** The differences between boards must be real, not declared. They are obtained by
configuring the hardware:

| Class | How it is obtained | How many | Tasks per round |
|---|---|---|---|
| Strong | full CPU clock, Ethernet at the highest speed | 8 (2 per cluster) | 8 |
| Medium | reduced CPU clock and/or reduced Ethernet | to be decided | 5 |
| Weak | lowest CPU clock and reduced Ethernet | to be decided | 2 |

- The 8 strong boards are spread 2 per cluster, so that every cluster has a valid substitute if its
  coordinator dies.
- The exact clock and Ethernet values are chosen when we explore the hardware, among those the
  Zedboard really supports.
- Memory does not distinguish the classes: it was removed from the capability (section 7).

**Attackers.**
- 6 of 20 (30%): 4 malicious and 2 on-off, plus the board with the second ID.
- Which physical boards act as attackers, and in which cluster they end up, is decided by the PC with
  PARAMS and recorded as ground truth.

*To be decided:*
- how many medium and how many weak boards;
- whether the attackers sit on boards of different classes. This is recommended, to see that the
  protocol does not confuse "weak" with "malicious".

## 3. Roles and a single firmware

One firmware for all the boards. It contains the code of every role, and a variable `role` decides which
part is active. The reason: a worker can become coordinator during the run (promotion or replacement),
and with two different firmwares the board would have to be reprogrammed in the middle of the
experiment.

| Role | What it does | What it does not do |
|---|---|---|
| BOOT | in rounds 0-5: announces itself, takes part in the public admission and in the all-against-all rounds | receives no tasks |
| WORKER | runs tasks and challenges, sends HBs, answers the CHECKs | checks nobody, keeps no table |
| CANDIDATE | like WORKER, but it is on the list to become coordinator (trust > 0.9 for 2 rounds and capability ≥ 0.75) | does not coordinate until a seat is free |
| COORDINATOR | generates data, sends WORK and hidden challenges, checks, keeps the table, sends the SYNC, checks the other coordinators | runs no tasks |

**Attack behaviour.**
- The attackers use the same firmware too. The PC switches the behaviour on with PARAMS, for example
  `attack = sabotage`, `rate = ...`.
- The attack code really computes and then really corrupts (section 15).

**State of the role.** The role of a board is not its own claim:
- it is written in the shared table of the coordinators;
- it is announced with a signed ROLE_ANNOUNCE.

A board that claims to be a coordinator without a valid ROLE_ANNOUNCE is ignored.

## 4. Identity, keys, signature and parsing

### 4.1 Identity

- Every board has a `node_id` (e.g. n01...n22) and a physical source (`source`: IP or MAC, to be
  decided).
- **One ID per source.** If a source that already has an ID asks for another one, the source is banned
  and the first ID is deactivated too.
- **Valid IDs are only those with a loaded public key** (4.2): a node cannot invent a new identity.
- For the second-ID experiment we give the attacking board two keys on purpose, and the rule "one ID
  per source" has to find it.

### 4.2 Keys and signature

**Problem.** In a UDP packet the sender is a field anybody can write, like the sender on an envelope.
Without a signature n09 could send messages "from n05":
- false judgements at the admission;
- fake death reports;
- RESULT, SYNC or ROLE_ANNOUNCE messages in the name of others.

**Why not one shared key.** The attackers are our own boards: they would have the key too and could
sign as anybody.

**Decision: one key per node.**

1. Before the run, the PC generates a key pair for every board: private (secret) and public.
2. When a board is programmed, it receives its own private key and the public keys of all the others.
3. Every message is signed with the sender's private key (e.g. Ed25519).
4. The receiver checks the signature with the public key of the declared sender. Invalid signature →
   message dropped and counted in the LOG.

**Fallback if signing costs too much on the Zedboards** (to be measured):
- HMAC with a different key for every pair of nodes in the direct messages (20 nodes → 190 keys);
- Ed25519 signatures only in the broadcasts (admission, judgements, ROLE_ANNOUNCE, PARAMS).

**What the signature does not solve.** A node that signs with its own name but lies (wrong results,
false judgements). That remains the job of trust, redundancy and the median.

**Anti-replay.** Every message carries round and nonce. A message with a nonce already seen, or a round
that is too old, is dropped even if its signature is valid.

### 4.3 Parsing

The parser turns the received bytes into fields. Without blocking and without reading outside the
buffer, it must drop:

- packets shorter than the header, or with a declared length different from the real one;
- unknown message types or a different protocol version;
- senders that are not among the IDs with a key;
- rounds outside the accepted interval (too old or too far in the future);
- nonces already seen;
- invalid signatures.

Every drop is counted by type and sent in the LOG: an attacker sending malformed packets must be
visible in the data.

## 5. Message format

All messages are UDP. Heartbeats and work (tasks, challenges) travel in separate messages, so that a
delay in a computation does not make a node look dead.

### 5.1 Common header (proposal, to be confirmed in the code)

| Field | Size | Meaning |
|---|---|---|
| version | 1 byte | protocol version |
| type | 1 byte | message type (table 5.2) |
| length | 2 bytes | payload length |
| sender | 2 bytes | node_id of the sender |
| dest | 2 bytes | node_id of the receiver, or a reserved value for broadcast |
| round | 4 bytes | round number of the sender |
| nonce | 8 bytes | unique number per message (anti-replay) |
| payload | variable | content of the type |
| signature | 64 bytes (Ed25519) or 32 bytes (HMAC-SHA256) | signature over all the previous fields |

The sizes are a format proposal, not a measurement: they are fixed when we write the `messages`
module.

### 5.2 Message types

| Message | From → to | When | Payload |
|---|---|---|---|
| PARAMS | PC → broadcast | before the run | all the parameters of section 16, data seed, attack role per board |
| START | PC → broadcast | start of the experiment | none |
| ANNOUNCE | board → broadcast | round 0 | node_id, source |
| JOIN_REQ | new node → broadcast | late join | node_id, source |
| ADM_CHALLENGE | challenger → broadcast | admission | type, input data, challenge ID |
| ADM_ANSWER | challenged → broadcast | admission | challenge ID, result |
| JUDGEMENT | every judge → broadcast | admission and rounds 1-5 | for every judged node: valid/total, measured times |
| ADMITTED / REJECTED | coordinators (or everybody, in rounds 0-5) → broadcast | after the judgement | outcome, assigned coordinator |
| ELECTION_LIST | every node → broadcast | round 5 | the 4 computed coordinators |
| HB | worker ↔ coordinator, coordinator ↔ coordinator (PEER_HB) | every heartbeat interval | worker: counters for the self-report; coordinator: round number |
| WORK | coordinator → worker | every round | task ID, type, data; tasks and hidden challenges have the same format |
| RESULT | worker → coordinator | for every WORK | task ID, result or refusal |
| CHECK / CHECK_REPLY | coordinator ↔ worker | in place of some HBs | echo, timestamp or self-report |
| PEER_CHALLENGE / PEER_ANSWER | coordinator ↔ coordinator | every round | like a hidden challenge |
| SYNC | coordinator → other coordinators | end of round | rows of its own workers, task assignment (who did which), judgements of the other coordinators |
| SYNC_REQ | coordinator → another coordinator | if the data are old | requested round |
| ROLE_ANNOUNCE | coordinators → broadcast | after election, replacement or promotion | new role, worker assignment |
| LOG | every board → PC (separate port) | end of round | local state and counters; measurement only |

Messages removed compared to the earlier versions:
- **DEAD_REPORT.** The death of a coordinator is seen by the other coordinators from the PEER_HBs.
- **Reserve coordinator.** The workers follow the ROLE_ANNOUNCE in broadcast.

## 6. Real work: tasks, challenges and checks

### 6.1 Difference between a task and a challenge

| | Task | Hidden challenge |
|---|---|---|
| Purpose | give the system useful work | check whether the worker computes honestly |
| Does the coordinator know the result? | no | yes, it really computes it before sending |
| How it is checked | redundancy: 2 workers, a third one if they differ (section 11) | comparison with the coordinator's answer |
| Format | identical | identical |
| Does the worker know which one it is doing? | no | no |
| How many per round | 8 / 5 / 2 for strong / medium / weak | 1, in a random position among the tasks |
| Score it updates | b_task | b_challenge |

### 6.2 The five computations

None of these is machine learning: they are hashes, sorts and integer arithmetic.

| Type | Input (generated by the coordinator) | Computation | Returned result | Check |
|---|---|---|---|---|
| HASH | block of random bytes, size S_hash | SHA-256 of the block | 32-byte digest | exact equality |
| SORT | array of N_sort random 32-bit integers | ascending sort | SHA-256 of the sorted array (32 bytes) | exact equality |
| MATVEC | N_mv × N_mv matrix and vector of random 32-bit integers | matrix-vector product, arithmetic modulo 2³² | SHA-256 of the result vector | exact equality |
| RANGE | array of N_range random integers + interval [lo, hi] | count, minimum and maximum of the values in the interval | three integers | exact equality |
| SEQUENCE | random seed + number of steps K | K steps of a deterministic recurrence (e.g. a 64-bit LCG) | last value + SHA-256 of the sequence | exact equality |

- MATVEC replaces the "math" challenge of the paper. It is the same idea (arithmetic), but on data of
  real size.
- When the output would be large (SORT, MATVEC, SEQUENCE), the result is compressed into a hash. Only
  32 bytes are compared instead of the whole array, and the worker still has to compute everything to
  get them.
- The sizes S_hash, N_sort, N_mv, N_range and K are parameters. They are fixed by measuring the weak
  board: large enough to require real work, small enough that an honest weak board answers within the
  timeout with a margin.
- The input data come from a pseudo-random generator of the coordinator. It is seeded with the PARAMS
  seed combined with the round and the coordinator ID, so the run is repeatable and the data differ in
  every round.

### 6.3 Valid answer

An answer is valid if:
1. the result is correct;
2. it arrives within the timeout, measured by the judge from sending the WORK to receiving the RESULT;
3. the signature is valid.

If one of the three is missing, the outcome is negative. An explicit refusal is not a wrong answer
(section 10).

### 6.4 Consistency checks (attached to the heartbeats)

| Check | What the coordinator sends | What the worker returns | What is checked | What it finds |
|---|---|---|---|---|
| ECHO | random nonce + block of bytes | the same bytes | equality; measured round-trip time | corrupted data, abnormal delays |
| TIMESTAMP | request | value of the worker's hardware timer | the value always grows; its drift against the coordinator's timer stays within a threshold | recorded and resent answers (replay), forged clocks |
| SELF-REPORT | request | its own counters: tasks received, completed, refused, HBs sent | comparison with the coordinator's records | a node lying about its own work |

The CHECKs replace some HBs; a parameter decides every how many HBs. A failed CHECK updates
b_challenge like a wrong challenge.

### 6.5 At the admission

The 10 admission challenges are chosen among the 7 types of the paper, all really computed:
- HASH;
- SEQUENCE;
- RANGE;
- MATVEC (in place of math);
- ECHO;
- TIMESTAMP;
- SELF-REPORT.

At the admission, the self-report is the configuration declared by the node (e.g. its clock), compared
with the speed measured by the judges.

How to spread the 10 challenges over the 7 types is to be decided. Proposal: at least one per type,
and the other 3 among the compute types.

## 7. Measured capability

The capability says how much work a board can take. It is never declared by the node: it is measured
by whoever checks.

| Component | How it is measured | Who measures it | Weight |
|---|---|---|---|
| CPU | time for a reference task of fixed size (SHA-256 of a fixed block), from sending to answer, minus the network time measured with ECHO | the judges (rounds 1-5), then the node's coordinator | 0.5 |
| Bandwidth | time to receive a test transfer of fixed size | whoever receives the transfer | 0.5 |
| Memory | — | — | removed from the formula |

**Normalisation.** Every component is brought between 0 and 1 against the fastest board measured in the
same run:
- CPU_norm = minimum time / time of the node;
- the bandwidth is normalised the same way.

capability = 0.5 · CPU_norm + 0.5 · bandwidth_norm

In rounds 1-5 every node is measured by all the others. The median of the measurements is used, so an
attacker reporting false times about another node does not move the value.

**Use of the capability:**
1. how many tasks a worker receives (8/5/2);
2. election and promotion (threshold 0.75);
3. in phase 3, comparing the observed slowness with the expected one, to find who slows down on
   purpose.

*To be decided / measured:*
- size of the reference block and of the test transfer;
- capability thresholds that separate strong, medium and weak. They are fixed by looking at the real
  measurements of the three classes.
- whether the capability is measured again during the run or stays the initial one. Proposal: it is
  measured again now and then, to find who slows down on purpose.

## 8. Node state and shared table

**Basic rule:** the trust of a node never lives on the node itself. It is written by the coordinator
that checks it.

- Every coordinator keeps the full table, one row per node.
- Every coordinator writes only the rows of its own workers; it receives the others with the SYNC.
- When a worker changes cluster, its row follows it: trust, b and bad_rounds do not start again from
  zero.
- The rows of the coordinators are written by the other coordinators (median of the judgements).

| Field | Type | Content | Written by | When it changes |
|---|---|---|---|---|
| node_id | integer | identity | whoever admitted the node | at the admission |
| source | IP or MAC | physical source | whoever admitted the node | at the admission |
| role | enum | BOOT, WORKER, CANDIDATE, COORDINATOR | coordinators | election, promotion, replacement |
| coordinator_id | integer | cluster it belongs to | coordinators | assignment, replacement |
| capability | 0-1 | 0.5·CPU + 0.5·bandwidth (section 7) | judges | at the admission and if measured again |
| b_challenge | 0-1 | score from hidden challenges and CHECKs | the node's coordinator | end of round |
| b_task | 0-1 | score from redundancy and refusals | the node's coordinator | end of round |
| b | 0-1 | min(b_challenge, b_task) | the node's coordinator | end of round |
| trust | 0-1 | EMA of b | the node's coordinator | end of round |
| streak_c, streak_t | integer | positive outcomes in a row (for the bonus), one per score | the node's coordinator | at every outcome |
| bad_rounds | integer | rounds in a row with b < 0.5 | the node's coordinator | end of round |
| high_rounds | integer | rounds in a row with trust > 0.9 (for the promotion) | the node's coordinator | end of round |
| missed_hb | integer | HBs missed in a row | the node's coordinator | at every interval |
| refusals | window | refusals in the last 10 rounds | the node's coordinator | at every RESULT |
| status | enum | ACTIVE, FAILED, DEACTIVATED | coordinators | events |
| round | integer | round of the last write | the node's coordinator | at every write |

**Local state of the worker** (not shared): node_id and keys, current coordinator, current round, task
in progress, counters for the self-report.

**Extra local state of the coordinator:**
- full table;
- task counter of the round;
- expected answers of the hidden challenges;
- task → worker assignment;
- last PEER_HB received from every coordinator;
- judgements of the other coordinators.

*To be decided:* keep the BLACKLISTED and DEGRADED states of the simulator, or simplify to the 3
states above. Proposal: 3 states; the source banned for a second ID is DEACTIVATED, with a reason in
the LOG.

## 9. Start: rounds 0-5

In the first rounds there is no coordinator. Everybody checks everybody, in public. At round 5 every
node computes by itself the same coordinators from the same table.

### 9.1 Round 0: start and announcement

1. The PC sends PARAMS (signed by the PC) and then START.
2. Every board starts its own round counter and sends ANNOUNCE in broadcast.
3. After a collection time (parameter), every node has the list of the participants, sorted by ID.

### 9.2 Public admission

**Who challenges whom.** It is decided by a public hash, not by a person. For node X, the challengers are
the 10 nodes given by SHA-256(seed, X, i) for i = 1...10, discarding X and duplicates. Anybody can redo
the computation and check it.

**How an admission challenge works:**

1. The challenger sends ADM_CHALLENGE in broadcast: type, data, ID.
2. The challenged node answers with ADM_ANSWER in broadcast, directly itself. Nobody forwards it in its
   place, so nobody can alter it.
3. Every node that listens recomputes the result by itself, and measures with its own clock the time
   between the challenge and the answer.
4. Everybody judges every challenge valid or not valid, and publishes its judgements (JUDGEMENT).

**Outcome.** For every node the median of the judgements is taken: the node is admitted if the median
says at least 8 valid out of 10. A minority of liars can then neither fail an honest node nor pass an
accomplice.

**Why in broadcast.** If the challenge and the answer went through a single node, that node could lie
about what was asked or answered. In broadcast, everybody sees the same signed messages.

### 9.3 Rounds 1-5: all against all

- Every admitted node sends 1 challenge to each of the others: with 20 nodes that is 20 × 19 = 380
  challenges per round.
- Types: the five computations of section 6.2.
- Every node publishes in a JUDGEMENT the outcome of the 19 challenges it sent.
- Outcome of the round for node X (proposal): the median of the 19 judgements on X. Positive → positive
  outcome, negative → negative outcome; then b and trust are updated as in section 12.
- Starting values: b = valid/10 of the admission, trust = 0.5.
- In the same period the capability is measured (section 7), with the median of the measurements.

Example with an always-correct node (b at 1.0, α = 0.3): trust goes 0.50 → 0.65 → 0.755 → 0.83 → 0.88 →
0.92 at round 5. It is then above the 0.75 threshold to be a candidate.

### 9.4 Round 5: first election

1. Candidates: status ACTIVE, capability ≥ 0.75, trust ≥ 0.75.
2. Order: capability descending, then trust descending, then ID ascending.
3. The first 4 become coordinators. If there are fewer than 4 candidates, those available are elected;
   if there are 0, the all-against-all rounds continue.
4. Check: every node publishes its ELECTION_LIST. If a lost message produced different lists, the
   majority list wins.

### 9.5 Cluster formation (proposal)

The rule must be deterministic, so that everybody computes the same assignment:

1. the strong boards that were not elected go one per cluster, in ID order (they are the natural
   substitutes of the coordinator);
2. the other workers are spread in turn (round-robin) in ID order, up to 4 per cluster;
3. the coordinators send ROLE_ANNOUNCE with the assignment.

Unbalanced clusters (for example after exclusions) are accepted: there is no rebalancing at every
round.

## 10. Cycle of a round (from round 6)

A round lasts 5 s (parameter, from the paper). Every coordinator paces the round of its cluster with its
own timer: there is no global clock (alignment in section 13).

### 10.1 Sequence in the round

| Phase | Who | What happens |
|---|---|---|
| 1. Start | coordinator | increments the round, resets the task counter, generates the data of the round |
| 2. Heartbeat (the whole round) | worker ↔ coordinator, coordinator ↔ coordinator | real UDP packets at a fixed interval, from a hardware timer |
| 3. Work | coordinator → worker | WORK by capability: 8 / 5 / 2 tasks + 1 hidden challenge in a random position |
| 4. Computation | worker | really computes and sends RESULT, or a refusal |
| 5. Check | coordinator | challenge: comparison with the known answer; task: comparison between the 2 workers, a third if needed (section 11) |
| 6. Consistency checks | coordinator ↔ worker | CHECK in place of some HBs |
| 7. Check between coordinators | coordinator ↔ coordinator | 1 PEER_CHALLENGE to each of the other 3 |
| 8. Update | coordinator | b_challenge, b_task, b, trust, bad_rounds, high_rounds of its own workers (section 12) |
| 9. Decisions | coordinator | exclusions, FAILED, promotions; first it checks that the data are at most 2 rounds old (section 13) |
| 10. SYNC | coordinator → other coordinators | rows of its own workers, task assignment, judgements of the coordinators |
| 11. LOG | every board → PC | line of the round |

### 10.2 Real heartbeats

- Every HB is a real UDP packet, sent by a hardware timer at a fixed interval (parameter, to be
  measured). Starting proposal: 1 per second during the development.
- The receiver records the arrival time. If nothing arrives within the interval (plus a tolerance,
  parameter), that HB is lost.
- No random probability. An HB is lost only for a physical cause: board switched off, firmware stopped,
  cable unplugged, congested network.
- HBs go both ways: the worker knows whether its coordinator is alive, and the coordinator knows whether
  the worker is alive.
- HBs and work are separate messages. A worker busy with a long computation keeps sending HBs: the timer
  has to be driven by an interrupt, not by the computation loop.
- The coordinator's HB carries the round number; the worker's HB carries the counters for the
  self-report.

### 10.3 Timeout

- An answer counts if it arrives within the timeout measured by the judge.
- Starting value from the paper: 500 ms. It must be checked on the Zedboards: it must be above the time
  of an honest weak board on the longest computation, with a margin.
- The timeout may depend on the type of computation (to be decided after the measurements).

### 10.4 Refusals

- A worker can refuse a task (RESULT with a refusal flag), for example if it is overloaded.
- A refusal neither rewards nor penalises.
- The coordinator sends fewer tasks to whoever refuses often.
- If the refusals exceed 20% of the tasks in the last 10 rounds, every further refusal counts as a wrong
  answer (b_task).
- A refused hidden challenge: it is to be decided whether it counts as a normal refusal. Proposal: yes,
  same rule, because the worker does not know it is a challenge.

### 10.5 Unfinished work

If a worker becomes FAILED, only its unfinished tasks go to other workers. The results already delivered
remain valid.

## 11. Task redundancy and public pair rule

### 11.1 Basic rule

Every task whose result the coordinator does not know always goes to 2 workers of the same cluster.

| Case | What happens | Effect on the score (b_task) |
|---|---|---|
| The 2 results match | valid task | positive outcome for both |
| The 2 results differ | the task goes at once to a third worker | — (wait for the third) |
| The third matches one of the two | the majority result wins (2 against 1) | positive for the 2 of the majority, negative for the one left in the minority |
| All three differ | no penalty; the coordinator computes the task itself and records an anomaly | none (the case is to be looked at in the LOGs) |
| One of the two does not answer within the timeout | negative outcome for it; the task goes to another worker | negative for the one that did not answer |

The hidden challenge goes to a single worker: its result is known, no redundancy is needed.

### 11.2 Who chooses the pair: nobody

If the coordinator chose the pair, a malicious coordinator could always send the same task to two
accomplices. They would give the same wrong result without being found. For this reason the pair is
decided by a public computation:

1. The active workers of the cluster are sorted by ID; the possible pairs are listed in order (with 4
   workers there are 6).
2. Every task has a fixed input: (round, coordinator ID, task number).
3. Pair = SHA-256(round, coordinator ID, task number) modulo the number of pairs.
4. If a third worker is needed, a second hash is taken: SHA-256(round, coordinator ID, task number,
   "third") modulo the number of remaining workers.

**Example.** The cluster of C1 has workers n05, n06, n07 and n08, so the pairs are:

| Pair | Workers |
|---|---|
| 0 | n05 + n06 |
| 1 | n05 + n07 |
| 2 | n05 + n08 |
| 3 | n06 + n07 |
| 4 | n06 + n08 |
| 5 | n07 + n08 |

- Round 40, task 1 → hash mod 6 = 1 → n05 + n07.
- Task 2 → another value → another pair.

The pairs change at every task and every round. Over many tasks every pair comes out about the same
number of times, so two accomplices end up together about 1 time in 6.

### 11.3 Why the coordinator cannot cheat

- **Progressive task numbers:** 1, 2, 3... without gaps. The coordinator cannot try different numbers
  until the pair it wants comes out.
- **Check in the SYNC:** the coordinator writes which workers did which task. The other coordinators
  redo the hashes and check that the numbers are consecutive. If the pairs differ from the computed
  ones, or numbers are skipped, the outcome is negative for that coordinator (judgement between
  coordinators, section 13).

### 11.4 Edge cases (proposal)

- **Only 2 active workers in the cluster:** the pair is forced. If they do not match, there is no third
  worker, and the coordinator computes the task itself to decide.
- **Only 1 active worker:** no redundancy. The coordinator recomputes a sample of the tasks (frequency to
  be decided).
- **A worker of the pair is FAILED:** the task goes to the next worker in the order of the hashes.

### 11.5 Declared limit: collusion

Two accomplices that talk in secret can notice that they received the same data, and give the same wrong
answer only in that case: the redundancy does not see them.

Phase-3 countermeasure: the **paired challenge**. Now and then the coordinator sends the same hidden
challenge, with a known answer, to two workers. Whoever gives a wrong answer together, believing to be
in a pair, is found.

## 12. Behaviour and trust

The update rules are those of the TRACED simulator. The only changes: there are two scores, and b is
their minimum.

### 12.1 Formulas

b_x ← clip[0,1](b_x + r), for x ∈ {challenge, task}

b = min(b_challenge, b_task)

t_s = 0.3 · b_s + 0.7 · t_{s-1}

| Rule | Value |
|---|---|
| Positive outcome | r = +0.10 at the first, then +0.01 for every positive outcome in a row, at most +0.20 |
| Negative outcome | r = −0.20, and the series of positives starts again from zero |
| b_challenge is updated with | hidden challenge and CHECKs (echo, timestamp, self-report) of the round |
| b_task is updated with | redundancy (agreement, minority, timeout) and refusals over the quota |
| Frequency | each score is updated once per round, at the end of the round |
| Initial values | b_challenge = b_task = valid/10 at the admission; trust = 0.5 |
| Limits | b stays between 0 and 1 |
| Bad round | b < 0.5 at the end of the round |
| Exclusion | 5 bad rounds in a row → DEACTIVATED |
| Missed heartbeats | 3 in a row → FAILED and trust − 0.5, applied only once |
| Promotion | trust > 0.9 for 2 rounds and capability ≥ 0.75 → coordinator if a seat is free (fewer than 4), otherwise CANDIDATE, first in the list |
| Demotion of a coordinator | trust < 0.5 (median of the judgements of the other coordinators) |

### 12.2 Outcome of the round (proposal, to be reviewed in the tests)

In a round a worker runs several tasks, but each score is updated once. Proposed rule:

- **b_task:**
  - negative if the round has at least one negative outcome (minority, timeout, refusal over the
    quota);
  - positive if there is at least one valid task and no negative;
  - unchanged if no task was evaluated in the round.
- **b_challenge:** negative if the hidden challenge or at least one CHECK of the round failed; otherwise
  positive.

Alternative to try if a "low-frequency" sabotage goes unnoticed: a −0.20 for every negative outcome
instead of one per round.

### 12.3 Why the minimum and not the mean

A saboteur that answers the challenges correctly but gets all the tasks wrong has b_challenge = 1, and a
b_task that falls to 0.
- With the mean, b = (1 + 0)/2 = 0.5, which is never below 0.5: it would never be excluded.
- With the minimum, b = 0 and it is excluded.

### 12.4 Example: saboteur from round 6

It reaches round 5 with trust 0.916 and b_task = 1.0, then always gets the tasks wrong.

| Round | b_task | b = min | trust | bad_rounds |
|---|---|---|---|---|
| 6 | 0.8 | 0.8 | 0.881 | 0 |
| 7 | 0.6 | 0.6 | 0.797 | 0 |
| 8 | 0.4 | 0.4 | 0.678 | 1 |
| 9 | 0.2 | 0.2 | 0.534 | 2 |
| 10 | 0.0 | 0.0 | 0.374 | 3 |
| 11 | 0.0 | 0.0 | 0.262 | 4 |
| 12 | 0.0 | 0.0 | 0.183 | 5 → DEACTIVATED |

Computation: trust = 0.3 · b + 0.7 · trust of the previous round. For example, round 6: 0.3 · 0.8 + 0.7 ·
0.916 = 0.881.

### 12.5 Example: honest worker

Admitted with 10/10: b_challenge = b_task = 1.0. Every round is positive, and b stays at 1.0 (its limit)
while trust rises towards 1. After 2 rounds above 0.9 it is a candidate for promotion, if its
capability is ≥ 0.75.

### 12.6 Coordinators

No single node writes the trust of a coordinator:
- every other coordinator judges it (PEER_HB, PEER_CHALLENGE, check of the pairs in the SYNC);
- the median of the 3 judgements is the value.

A lying coordinator alone cannot bring down an honest one.

## 13. Coordinators

### 13.1 Number

- Always at least 4 coordinators, as long as there are valid candidates.
- The coordinators run no tasks: they generate data, compute the challenges, check, and keep the table.
- They compute a task only when it is needed to decide (three different results, a cluster with fewer
  than 3 workers).

### 13.2 Mutual check

At every round, every coordinator does three things towards each of the other 3:

1. exchanges PEER_HBs for the whole round;
2. sends 1 PEER_CHALLENGE (a computation of section 6.2 with a known answer) and checks answer and time;
3. in the SYNC it receives, checks:
   - the redundancy pairs;
   - that the task numbers are consecutive;
   - that the rows are consistent (e.g. a worker shown as excluded without 5 recorded bad rounds).

Every check gives a positive or negative outcome that updates the judgement of that coordinator. The
trust of the coordinator is the median of the judgements of the other 3.

### 13.3 SYNC

- At the end of the round, every coordinator sends to the others:
  - the updated rows of its own workers;
  - the task → worker assignment of the round;
  - its own judgements of the other coordinators.
- Only data of the same round are compared.
- **Old data.** Suppose an important decision (exclusion, election, promotion, replacement) needs rows
  that are more than 2 rounds old. The coordinator then sends SYNC_REQ and waits for the answer before
  deciding.
- A lost SYNC does not block the round: the ordinary decisions (scores of its own workers) do not depend
  on the other clusters.

### 13.4 Alignment of the rounds

Why the rounds drift apart:
- every board has its own crystal, and the 5 s are not identical;
- the start signal arrives at different instants, or gets lost;
- a new or restarted coordinator starts again from its own counter.

Rule:

1. Every PEER_HB carries the sender's round number.
2. A node that receives a higher round than its own closes the current round at once (update with the
   data it has) and moves to that one.
3. A node that receives a lower round does nothing: the other one will align.
4. The workers follow the round written in their coordinator's HB.
5. A board that missed the PC's start signal learns the round from the first heartbeat it receives.

Protection: a very large round jump (over a limit, parameter) is ignored and recorded in the LOG, so
that a malicious coordinator cannot make everybody jump ahead.

### 13.5 Promotion and demotion

- **Promotion:** a worker with trust > 0.9 for 2 rounds and capability ≥ 0.75.
  - If there are fewer than 4 coordinators, it becomes a coordinator.
  - Otherwise it becomes a CANDIDATE, in a list sorted by (capability, trust, ID) and shared in the
    SYNC.
- **Demotion:** a coordinator with trust < 0.5 according to the median of the other 3.
  - It goes back to WORKER, and its row follows it.
  - Its seat goes to the first of the candidate list, otherwise to the best of its cluster.
- Nobody removes an honest coordinator: a better candidate waits for a free seat.

## 14. Faults and joins

No case needs a central node: the data for every decision are in the shared table of the coordinators.

### 14.1 Dead coordinator (e.g. C1)

1. **Detection:** at least 2 of the other 3 coordinators receive no PEER_HB from C1 for 3 in a row → C1
   is declared dead. A majority is needed, so a lying coordinator alone does not bring down a live one.
2. **Choice of the substitute:**
   - the best of C1's cluster above the thresholds (capability, then trust, then ID);
   - if none is valid, the first of the candidate list;
   - if the list is empty, the best of the other clusters.
3. **ROLE_ANNOUNCE in broadcast, signed:** the workers of C1 receive it (they are on the same switch)
   and move to the new coordinator.
4. **While waiting**, the workers of C1 receive no more HBs from their coordinator. They stay waiting,
   keep the tasks in progress, and keep sending HBs to the old address until the ROLE_ANNOUNCE arrives.
5. **Rows of C1's workers:** the new coordinator takes them from its own copy of the table (last SYNC).
   If they are more than 2 rounds old, it asks the others with SYNC_REQ.
6. **Number:** at least 4 coordinators remain, as long as there are valid candidates.
7. **Extreme case:** if no coordinator is left, the nodes go back to all against all (section 9.3) and
   elect again.

Neither the "reserve coordinator" nor the DEAD_REPORT message exists any more.

### 14.2 FAILED worker

- The coordinator counts 3 HBs missed in a row → status FAILED, trust − 0.5 only once.
- Only the unfinished tasks go to other workers.
- The FAILED worker receives no work until it comes back (14.3).

### 14.3 Node that comes back

1. **It redoes the admission:** 10 challenges, at least 8 valid. The admission is only a gate.
2. **If it passes,** trust, b_challenge, b_task and bad_rounds stay as before (taken from the shared
   table). Switching off and on again does not clean the score.
3. **It goes back to the cluster it left,** if there is room; otherwise to the one with fewest workers.

### 14.4 Node joining later

1. It sends JOIN_REQ in broadcast.
2. Only the coordinator with fewest workers answers (on a tie, the lowest ID). It makes the 10
   challenges.
3. Challenges and answers go in broadcast, so the other coordinators can recompute them and measure the
   times too (same principle as the public admission).
4. If it passes, it becomes a worker of that coordinator with trust 0.5 and b = valid/10.

### 14.5 Second ID from the same source

- A source that already has an ID asks for another one: the source is banned, and the first ID is
  deactivated too.
- The check is made on the shared table (field `source`), so all the coordinators see it.

### 14.6 How the faults are caused in the experiment

The faults must be real:

- **Crash:** physical power-off of the board or stop of the firmware (to be decided which, or both).
- **Lossy link:** a physical cause. For example, real traffic that congests that board's port, or
  unplugging and plugging back the cable. To be decided when we see the hardware.
- **Return:** power-on of the board or restart of the firmware.

## 15. Attackers in 3 phases

**General rule.** An attacker misbehaves in one of two ways:
- it really computes and then really corrupts (for example, it changes some bytes of the result);
- or it does not compute and answers with arbitrary data.

The other nodes find it only with their real checks. The attack behaviour is switched on with PARAMS,
and the PC records who is an attacker (ground truth).

**Distribution:** 6 of 20 (4 malicious + 2 on-off), plus the board with the second ID and the node
joining later. The late node is honest and is used to test the join.

### 15.1 Phase 1: simple attackers

They are used to verify that the protocol works.

| Attacker | Goal | What it does | Who finds it | Where |
|---|---|---|---|---|
| Sabotage | corrupt the results | computes and then alters the result | redundancy (minority) | b_task |
| Freeloader | get work without working | answers at once with arbitrary data, without computing | redundancy and hidden challenge | b_task, b_challenge |
| Delay | slow the system down | answers correctly but after the timeout | timeout | b_task, b_challenge |
| On-off | become coordinator and then attack | behaves well, gets promoted, then discards tasks and lies in the SYNC | check between coordinators, median of 3 | coordinator trust |
| Second ID | count twice | second identity on the same board | rule "one ID per source" | admission |

### 15.2 Phase 2: smart attackers

They look for the weak points of the fixed rules of TRACED.

| Attacker | What it does | Why it may pass |
|---|---|---|
| Under-threshold sabotage | sabotages only now and then, just enough to keep b above 0.5 | the positives between two sabotages recharge b |
| On-off of 4 rounds | misbehaves for 4 rounds, then behaves well | the exclusion needs 5 bad rounds in a row |
| Slandering coordinator | as coordinator, writes false outcomes about an honest worker | the worker's trust is written only by its coordinator |
| Collusion | two accomplices give the same wrong result when they end up in a pair | the redundancy sees only disagreements |
| Delay at the limit | answers just under the timeout | technically valid, but it slows the system down |
| Liar | false self-report | depends on how often the CHECKs come |
| Replay | resends old answers | nonce + timestamp should stop it (to be verified) |

### 15.3 Phase 3: countermeasures

| Countermeasure | Against whom | Idea |
|---|---|---|
| Window 5 in 10 | on-off, under-threshold | excluded with 5 bad rounds in the last 10, not only in a row |
| Audit between clusters | slandering coordinator | now and then another coordinator checks an accused worker directly |
| Paired challenge | collusion | the same hidden challenge to two workers: whoever gets it wrong in a pair is found |
| Slowness against capability | delay at the limit | the response time is compared with the one expected from the measured capability |

The details of phase 3 are defined after seeing the results of phase 2.

### 15.4 Choices of the attackers (to be decided during the implementation)

To decide which tasks to sabotage, an attacker needs a rule. Either a pseudo-random generator with a
seed from the PC (repeatable run), or a fixed rule (e.g. every third task). Chance decides only the
strategy, never the outcome of the check.

### 15.5 Offensive metrics

For every attacker:
- the round in which it is excluded;
- the corrupted tasks accepted before the exclusion;
- the rounds spent as coordinator (on-off);
- the honest nodes harmed (slander).

---

## Appendix A. The system as deployed

This appendix lists, section by section, what the deployment decided and measured. The ids in
brackets are the rows of [`DECISIONS.md`](../DECISIONS.md), which hold the options, the reason and the
data of every choice. All values are parameters in [`pc/params.json`](../pc/params.json), sent in
PARAMS before every run.

### A.1 Principles (sec. 1)

Kept as written:
- every value comes from the paper or from a measurement on the boards;
- every outcome comes from real computations and real packets;
- the PC only sends PARAMS/START and records the signed LOG lines.

Every run is repeatable from its seeds:
- the data seed;
- the public draw seed (P5a-2);
- the attack seed (P6-2).

### A.2 Hardware and network (sec. 2)

- **Boards:** protocol boards 13, 15-22 and 24-34 (20 boards). Board 35 joins late, board 36 is a spare
  (1a, 1b-rev, 1b-rev2).
- **Firmware base:** the lab base project, cleaned. Only start-up, platform layer, DIP switch reading,
  linker script and hardware platform are kept, with no FLAVIUM code. The BSP is regenerated from
  `system.hdf`: standalone, lwIP 2.0.2 raw API, UDP only (2). The lwIP / driver patches are in
  `firmware/BSP_PATCHES.md`.
- **No network broadcast:** a "to all" message is signed once, with dest 0xFFFF, and sent as identical
  unicast copies to every participant (8i). The ARP table is static, from PARAMS (8j).
- **Classes,** set at runtime by the PC through SET_HW (5b, 5c, 8f):

  | Class | Boards | CPU | Ethernet |
  |---|---|---|---|
  | strong | 8 (13, 15-21) | 666.7 MHz (divider 2) | 1000 Mb/s |
  | medium | 8 (22, 24-30) | 333.3 MHz (divider 4) | 100 Mb/s |
  | weak | 4 (31-34) | 166.7 MHz (divider 8) | 10 Mb/s |

  The late-join board 35 is medium (8f-conf).
- **Sending pace:** no board sends faster than its own link (7g).
- **Flood finding:** a flood of small frames can make a board deaf. This is a known hardware limit,
  outside the attacker model, and no flood tests were made afterwards (L1).

### A.3 Roles (sec. 3)

- One firmware with all the roles, as specified.
- A ROLE_ANNOUNCE is accepted only if it is signed and matches the ELECTION_LIST adopted by the majority
  (P3d).

### A.4 Identity, keys, parsing (sec. 4)

- **Identity:**
  - `node_id` = DIP switch number (8c).
  - Source = IP **and** MAC: an ID request is rejected, and the source banned, if either is bound to
    another ID (3).
  - Every coordinator checks the source on the frame it received itself (P5j).
- **Signatures:**
  - Ed25519 (Monocypher 4.0.2) on **every** message, one key pair per node, generated on the PC
    (`pc/keys.py`). The HMAC fallback was not needed (6).
  - The PC has its own key (node_id 0) and signs PARAMS and START (8g).
  - The keys are loaded over JTAG as a blob per board, never over the network.
- **Parser:** checks in a fixed order (8b):
  1. magic, version and length;
  2. run_id;
  3. dest;
  4. type valid for the role and the phase;
  5. sender known;
  6. round window (at most 3 rounds ahead, 8h);
  7. nonce;
  8. signature.

  The nonce carries the boot epoch, so it stays unique after a reboot (8d). The anti-replay check uses a
  window of 256 messages per sender, as in IPsec RFC 4303 (8b-rev). Every drop is counted in the LOG.

### A.5 Message format (sec. 5)

- **Header:** magic "T+", version, type, length, run_id, sender, dest, round, nonce, then the payload and
  a 64-byte Ed25519 signature (8a; layout in `firmware/src/traced_msg.h` and `pc/msg.py`).
- **Control messages** (PARAMS, START, ADMITTED/REJECTED, ELECTION_LIST, JUDGEMENT, ROLE_ANNOUNCE) are
  sent 2-3 times as identical copies, counted as duplicates by the receiver (8k).
- **LOG:** one signed line per board per round to the PC (8l).

### A.6 Real work (sec. 6)

- **Task sizes,** measured on the weak class (7a): HASH 131072 B, SORT 16384 integers, MATVEC 250 × 250,
  RANGE 65536 integers, SEQUENCE K = 10000.
- **Timeout:** 500 ms for every kind, the paper value (7b).
- **Challenge seed:** SHA-256 of the PARAMS seed, round, challenger, challenged and a random value of
  the challenger, carried in the signed challenge (7j).
- **CHECKs:** one per round in place of the 4th HB, rotating ECHO (1024 B), TIMESTAMP and SELF-REPORT
  (7d, P4-2a). TIMESTAMP is valid if the timer grows and its rate matches the observer's within 0.1%
  (P1b).
- **Admission:** 10 challenges, one of each of the 7 kinds plus 3 more among the compute kinds (7k).

### A.7 Capability (sec. 7)

- **CPU:**
  - every compute challenge of rounds 1-5 gives one sample;
  - the sample is the challenge time minus the time of a small ECHO in the same slot (P2b), divided by
    the reference time of its kind;
  - the result is normalised per kind (P2e, P2f-1).
- **Bandwidth:**
  - timed by the receiver on a 64 KB transfer (47 packets + a signed XFER_END with the SHA-256 of the
    data), sent in the last 1.2 s of every boot round (P2c, P2g, 8m);
  - a board never sends while it receives (P2h);
  - the median of the 19 measurements is used (P2d); the bandwidth reference is taken only from boards
    with a sample in every boot round (P5k-B).
- **Measured values:** capability 1.00 (strong), 0.75 (medium), 0.17-0.18 (weak).
- **Thresholds,** midway between the classes (P2f-2): strong ≥ 0.875, medium ≥ 0.46; coordinator
  candidates need capability ≥ 0.70.
- **The late board** is measured again by the coordinator that admits it (P5i).

### A.8 Node state (sec. 8)

- Three states: ACTIVE, FAILED, DEACTIVATED.
- The rows travel in the SYNC with quota, items, refusals, round outcomes, b_challenge, b_task, trust,
  bad rounds and status (P4-3c).

### A.9 Start, rounds 0-5 (sec. 9)

- **ANNOUNCE:** collected for 3 s after START (P1c).
- **Admission:** in 10 slots of 1 s (P1a).
- **Rounds 1-5:** the 19 challenges are sent in 19 slots of 200 ms; in slot s, node X challenges node
  X + s (7h).
- **Outcome of a round, a deviation from the median of sec. 9.3** (P2a):
  - a wrong answer needs a proof, and one proof is enough: the signed answer and the seed, checked by
    every node;
  - a judge caught with a false accusation is ignored from then on (P2j).
- **The bad rounds of rounds 1-5 count for the exclusion** (P3a).
- **Election and cluster order** (P5a; the PC sends the seed, P5a-2):
  1. class;
  2. then trust;
  3. then a public ticket SHA-256("DRAW", seed, ID), lowest first.
- **Clusters:** the non-elected strong boards go one per cluster; the others follow by capability, then
  ID, round-robin (P3b).
- **ELECTION_LIST** carries coordinators, clusters and excluded nodes. The majority is counted over the
  ACTIVE boards, and the election is repeated until a list has it (P3c, P5k).

### A.10 Round cycle (sec. 10)

- **Round length:** 5 s. Round 6 starts one whole round after the election (P4a).
- **Heartbeats:** 1 per second, tolerance 250 ms, 3 missed in a row → FAILED (7c).
- **Refusals:**
  - an honest worker refuses an item at once if its own estimate of the finish time is above 400 ms,
    i.e. 80% of the timeout (P4-2b);
  - the quota is the class quota × (1 − refusal rate of the last 10 rounds), at least 1 (P4-2c);
  - a refused hidden challenge counts as a normal refusal (P4-2d).

### A.11 Redundancy and pairs (sec. 11)

- **Quotas:** every worker has a quota of 8 / 5 / 2 items. The public hash chooses among the pairs that
  keep the remaining quotas pairable (P4b).
- **SYNC check:** the other coordinators check pairs, quotas and consecutive task numbers in the SYNC
  (P4-3c).

### A.12 Behaviour and trust (sec. 12)

- **Formulas and values:** those of sec. 12.1. Each score is updated once per round, with the rule of
  sec. 12.2 (P4c).
- **Coordinator trust:** every judge keeps its own score of the other coordinators with the worker
  rules, and the median of the judges is used (P4-3b).
- **Exclusion, in the final configuration:**
  - 5 bad rounds in a row, as in the spec;
  - **or** 4 negative rounds in the last 10 (P6-21, `neg_exclude=4`).

### A.13 Coordinators (sec. 13)

- **PEER_HB and PEER_CHALLENGE** between the 4 coordinators. The PEER_CHALLENGE is sent about 2 s after
  the round start (P4-3a).
- **SYNC:** at the end of every round, signed, checked at a 2 s deadline (P4-3c).
- **Promotion:** trust > 0.9 for 2 rounds, capability ≥ 0.70, and no negative outcome in the last 10
  rounds (P4-3d).
- **Demotion:** median trust below 0.5 (P4-3e).
- **Round alignment** (P5h):
  - a coordinator moves to a higher round only when at least 2 of the other 3 show it;
  - declared limit: at most 1 malicious coordinator out of 4.

### A.14 Faults and joins (sec. 14)

- **Crash:** CPU stopped over JTAG at a chosen round; return by redeploying the board (P5c).
- **Lossy link:** the receive side of the Ethernet controller switched off and on over JTAG, or the PHY
  powered down over JTAG MDIO (P5d, P5 step 2).
- **Lab confirmations** (P5 step 8):
  - a real power-off with the board's switch;
  - the PHY power-down. Pulling the cable by hand caused power-on resets of the boards, so it could not
    be used.
- **FAILED and return:**
  - the coordinator keeps sending its HB marked FAILED;
  - the worker then redoes the admission with JOIN_REQ;
  - a late join uses the same mechanism (P5e, P5f).
- **Dead coordinator:**
  - detected by 2 of the other 3;
  - replaced by the best candidate of its cluster, then by the candidate list, then by the other
    clusters (P5g).
- **Second ID:** asked at the boot and during the run (P5j). It was banned by all 19 other boards in
  every test.

### A.15 Attackers and countermeasures (sec. 15)

**Attacker setup:**
- attackers are honest during the boot and attack from the first work round (P6-1);
- the PC draws them every run with the attack seed: 2 on-off (strong); 4 malicious (1 strong, 2
  medium, 1 weak) (P6-3);
- the items to hit come from a seeded PRNG (P6-2).

**Attacker codes:**

| Phase | Codes |
|---|---|
| Phase 1 | 20 sabotage, 21 freeloader, 22 delay, 23 on-off |
| Phase 2 | 24 under-threshold, 25 on-off of 4 rounds, 26 slandering coordinator, 27 collusion, 28 delay at the limit, 29 liar, 30 replay |

**Countermeasures of phase 3** (P6-19 .. P6-25 bis), defined after the phase-2 measurements:

| Countermeasure | Spec 15.3 | As deployed |
|---|---|---|
| Window | 5 bad rounds in the last 10 | measured first as written (P6-20): it misses under-threshold and on-off of 4 rounds, which never have b < 0.5. Replaced by 4 **negative** rounds in the last 10 (P6-21) |
| Audit between clusters | another coordinator checks an accused worker | every accusation that would exclude a worker is audited by a coordinator of another cluster. The audit uses the signed proofs and a direct test (P6-23), plus the worker's self-report of its audit counters (P6-23 bis) |
| Paired challenge | same hidden challenge to two workers | 1 paired task in 4, drawn with the coordinator's secret PRF, is also computed by the coordinator. The same wrong answer from both → both negative and accused at once (P6-24) |
| Slowness against capability | response time vs measured capability | a round slower than 2.5 × the time expected from the measured CPU is negative. The direct test of the audit uses a limit of 1.75 × (P6-25, P6-25 bis) |

**Results in the final configuration** (20 boards, 30 work rounds, seeds 1-5;
`firmware/releases/traced_node_20261217_1151_p6-25b.elf`):
- **0 honest workers excluded** in every run;
- every attacker excluded, except two cases:
  - **replay** is never excluded, but it is harmless: all its copies are dropped and it causes 0
    negative rounds;
  - **phase-1 on-off coordinators** are not demoted, but they exclude no honest worker.
- the full table is in [`README.md`](../README.md#results-on-the-real-cluster).

**Declared limits:**
- a liar is caught only after an accusation;
- colluders get wrong tasks accepted until a paired challenge catches them;
- a slow attacker can stay just under the fixed factors;
- the paired challenge works only within a cluster.
