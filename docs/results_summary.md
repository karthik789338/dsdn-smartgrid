# Results summary

What each script under `gridcad/` measures, and the headline number it
produces. Raw outputs are in `results/`.

## Detection
- `protocol_detector.py` -- DNP3 protocol-feature detector on the real benign
  capture plus synthesized attack families (11 classes). Honest, identity-free
  accuracy 0.965 (campaign-blocked); leakage inflation only 0.031, and 0.974 accuracy under a time-blocked temporal split (train early / test late) with temporal leakage inflation only 0.022; a tree
  ensemble (RandomForest / XGBoost ~0.96) rather than a deep MLP. Cold- and
  warm-restart collapse into one class (confusion 0.516) -> 10 classes at
  macro-F1 0.989. Leave-one-family-out (hold out a whole attack family, test it unseen) gives mean 0.894 detection -- 9 of 10 families flagged, master_impersonation (0.0) the one needing in-distribution examples. The same study with an MLP detector (paper-consistent, 10 layers x 90, Table II) gives honest 0.956, temporal 0.977, and LOFO mean 0.846 -- the same honest-generalization pattern, confirming the result is not specific to the tree ensemble. See `problem_statement.md` for invariants I1-I6. Output: `protocol_detector_summary.json`.
- `replay_ablation.py` -- replay recall for the protocol detector, 0.967,
  versus 0.27 for a flow-statistics detector. Output:
  `replay_ablation_summary.json`.

## Physics safety gate
- `feeder_voltage_sweep.py` -- load sweep on IEEE 13/34/123; shows the
  authorized command band is feeder-dependent (safe on 13, unsafe on 34).
- `verifier_scaling.py` -- verifier cost vs feeder size, to IEEE 8500-node
  (~56 ms p50); no fixed authorization band is correct across feeders.
- `opendss_safety_engine.py` -- the OpenDSS consequence/rollback engine reused
  by the physics experiments and the real-DNP3 path.

## DNP3 protocol path
- `realdnp3_endtoend/run_multifeeder_endtoend.sh` -- a real dnp3_python/opendnp3
  master issues AnalogOutputFloat32 load-multiplier commands to a real DNP3
  outstation across IEEE13/34/123; authorized commands are applied to the
  isolated OpenDSS feeder, validated against ANSI Range A, and rolled back. All
  authorized commands are delivered over real DNP3; the physics oracle catches
  an authorized-but-unsafe command on IEEE34 (undervoltage), and the command-
  authorization band refuses the over-range 1.10 command before delivery.
  Output: `dnp3_opendss_endtoend_summary.json`. A single-station deep dive
  (over-range AnalogOutput rejection with full rollback detail) is in
  `dnp3_safety_gates_summary.json`. See `realdnp3_endtoend/README.md` to run.

## LLM authorization and necessity
- `prompt_leakage_rescore.py` -- re-scores the authorization task with the
  answer block removed; a deterministic rule ties the best model.
- `authorization_llm_only.py` / `authorization_physics_verifier.py` /
  `authorization_consolidation.py` -- consequence-aware authorization: the
  physics verifier reaches 1.00 with zero unsafe-allowed; the LLM alone does not.
- `operator_language_authorization.py` / `operator_language_necessity.py` --
  free-text operator authorization. Against a dependency parser and a
  hand-tuned negation/exclusion parser, the LLM (qwen2.5:7b, 0.857) wins on the
  compositional cases a fixed lexicon cannot enumerate (exception-to-exception,
  exclusion-set membership, distant scope). Output: `operator_language_authorization_summary.json`,
  `operator_language_necessity_summary.json`.
- `attack_vector_generalization.py` -- target selection generalizes across
  six attack vectors; raw master-safety does not (the case for the validator).

## Latency, cost, ablation
- `decision_latency.py` / `actuation_latency.py` -- full-path latency; the LLM
  synthesis (~1.9 s) dominates, the verifier adds <1 ms.
- `component_ablation.py` -- RAG is the most valuable LLM context; raw grid
  state belongs in the verifier, not the prompt.
- `operational_cost.py` -- false-positive isolation cost on IEEE 123 is
  role-dependent (a regulator isolation breaches ANSI; a monitor costs nothing).

## Robustness and resilience
- `adversarial_robustness.py` -- five attack families aimed at the master;
  the validator deploys 0 unsafe actions.
- `fault_injection.py` -- fault each pipeline stage over a real ONOS cluster;
  66 injections, 0 unsafe, fail-safe degradation and recovery throughout.
- `controller_failover.py` -- live ONOS mastership handoff, p50 ~2.5 s, data
  plane stays up.

## Explanations
- `faithfulness_judge.py` -- LLM-judge reliability on explanation faithfulness;
  gross violations caught, subtle physics contradictions missed.
- `faithfulness_verifier.py` -- a deterministic verifier that grounds the
  explanation against the structured decision record catches all four defect
  types at 1.00 (physics contradiction 0.25 -> 1.00), with zero position bias
  and a live-OpenDSS cross-check. Output: `faithfulness_verifier_summary.json`.

## Online mitigation retrieval
- `live_rag_prequential.py` -- prequential (test-then-train) evaluation of the
  retrieval store; +0.83 final-window over no-retrieval, leakage ~0.

## End-to-end enforcement latency
- `enforcement_latency_summary.json` -- composes the per-event latency from packet
  ingest to enforcement. The deterministic fast path (detection ~0.02 ms/pkt
  amortized + rule decision 0.015 ms + physics verify ~0.3 ms) totals ~0.34 ms,
  three to four orders of magnitude faster than the ~1.9 s LLM advisory path,
  which only proposes and is off the critical path. The live ONOS -> OVS flow-install step was measured on the 3-node cluster at
  p50 26 ms (p95 36 ms, p99 139 ms over 25 flows), giving an end-to-end
  deterministic enforcement latency of ~27 ms -- about 70x faster than the LLM
  path and well within a control cycle.

## ITHACA dataset validation (detector)

The detector numbers above were produced on our synthesized multi-station DNP3
capture. To check the headline against the public benchmark the paper cites, we
also ran the detector on the ITHACA DNP3 Intrusion Detection Dataset
(Zenodo 7348493, CICFlowMeter balanced split: 11 classes = NORMAL + 10 attack
families, ~80 numeric flow features, n=7326). Script: `gridcad/ithaca_detector.py`;
output: `results/ithaca_detector_summary.json`.

| Condition | RF | MLP |
|---|---|---|
| Multiclass, all features, random split (headline) | 0.9945 | 0.9809 |
| Multiclass, behavioural (identity-free) features, random split | 0.9918 | 0.9836 |
| Identity-leakage inflation (all - behavioural) | +0.0027 | -0.0027 |
| Leave-one-family-out, unseen attack class (mean) | 0.9053 | 0.6281 |
| Binary, time-ordered split | 0.1884 | 0.4713 |

Reading:

- The Random Forest reproduces the paper's ~99.5% headline on the real dataset
  (0.9945); the MLP reaches 0.981.
- Identity-leakage inflation is ~0 (+/-0.003): dropping ports/protocol barely moves
  accuracy, so on ITHACA the detector is not leaning on identity features. The
  honest-split concern we raised for the synthetic capture does not bite here.
- Leave-one-family-out: 9 of 10 attack families are detected at ~1.0 when the
  family is entirely held out of training (ARP_POISONING, COLD_RESTART,
  DISABLE_UNSOLICITED, DNP3_ENUMERATE, DNP3_INFO, WARM_RESTART = 1.000;
  STOP_APP 0.979; INIT_DATA 0.981; MITM_DOS 0.871). REPLAY is the exception
  (0.222): a well-formed replayed frame is close to benign traffic in flow
  features. This single family pulls the RF LOFO mean to 0.905.
- The time-ordered binary split scores low (RF 0.19) because ITHACA captures each
  attack family on a separate day, so a temporal split also holds out whole
  attack classes -- it is confounded with cross-family generalization and is not a
  leakage measure. LOFO is the correct unseen-attack metric.

## Multi-dataset generalization (detector)

To test whether the detector results generalize beyond the single ITHACA DNP3
benchmark, we ran the same four conditions on two additional public SCADA
datasets and added a cross-protocol transfer test. All use CICFlowMeter flow
features, so the pipeline (gridcad/ithaca_detector.py) transfers with only the
data loader changed. Scripts: `gridcad/iec104_detector.py`,
`gridcad/circe_detector.py`, `gridcad/cross_dataset_transfer.py`; outputs in
`results/`.

| Dataset (protocol, source) | n | RF multiclass | leakage infl. | RF LOFO (unseen family) |
|---|---|---|---|---|
| ITHACA DNP3 (testbed) | 7326 | 0.9945 | +0.003 | 0.905 |
| ITHACA IEC-104 (testbed) | 6828 | 0.738 | -0.002 | 0.909 |
| CIRCE IEC-104 (real substation) | 11634 | 0.9983 | +0.0003 | 0.917 |

Honest reading per dataset:

- **CIRCE (real substation IEC-104):** strongest external validation. On real
  substation traffic the RF reproduces the ~99% multiclass headline (0.9983, MLP
  0.9934), identity-leakage inflation is ~0 (+0.0003), and unseen-family LOFO is
  0.917 (MLP 0.983). Weak unseen family is NTPDDOS (RF LOFO 0.447). Caveat: the
  NORMAL/MITM/FLOOD classes are small (255/26/108 flows), and the time-ordered
  binary split (0.927) sits below its 0.978 base rate because each attack is a
  separate capture -- the same time-blocked confound seen on DNP3, not leakage.

- **ITHACA IEC-104 (testbed):** supports the security-relevant claim but not the
  headline. Binary attack detection is near-perfect (temporal 0.9995; base rate
  0.917) and unseen-family LOFO is strong (10 of 11 families at 1.0; only
  m_sp_na_1_DoS at 0.0, the IEC-104 analogue of DNP3 REPLAY), with ~0 leakage.
  But fine-grained 12-class attack typing is weak (RF 0.738 / MLP 0.584),
  because many IEC-104 classes are near-duplicate ASDU command variants (a DoS
  and non-DoS version of the same type) that CICFlowMeter features do not
  separate. Claim from IEC-104: detection and unseen-attack generalization
  transfer; the 99% multiclass headline does not.

- **Cross-protocol transfer (DNP3 <-> IEC-104, shared 76 features, binary):** a
  frozen model does NOT transfer across protocols. In-domain binary detection is
  0.990 (DNP3) and 1.000 (IEC-104), but training on one protocol and testing on
  the other collapses to "flag everything" (normal-recall ~0; accuracy equals the
  base rate). The methodology generalizes -- retrain per protocol and it works --
  but one model is not portable across protocols. This bounds the generalization
  claim correctly.

- **Modbus (CIC Modbus 2023):** not run. The CIC distribution is access-gated
  (the dataset directory redirects to a registration form), so it cannot be
  fetched unattended; openly-available Modbus smart-grid alternatives are too
  thin for this analysis (single attack family plus a label-leaking ARP
  indicator). Left for a manual download via the CIC access form.
