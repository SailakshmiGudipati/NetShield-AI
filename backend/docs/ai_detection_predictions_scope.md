# AI Detection Prediction History — Scope

This document describes the access scope of the Module 7 AI Detection prediction
history. It is documentation only: it does not change storage, the API,
permissions, or filtering behavior.

## Endpoint

`GET /api/v1/ai-detection/predictions` (and `GET /api/v1/ai-detection/predictions/{id}`)

Implemented in `backend/app/routers/ai_detection.py`. The endpoint is guarded by
`VIEW = require_permissions("network.view")` — any authenticated user with the
`network.view` permission may call it.

## Current behavior: GLOBAL history

Prediction history is stored in a single local JSONL file
(`PredictionHistory`, `backend/app/modules/ai_detection/prediction.py`) that is
**not partitioned by user or requestor**. Records contain prediction metadata
(prediction_id, dataset_id, task, predicted class/label, class probabilities,
confidence, model algorithm/run id, timestamp, experimental flag, limitations,
evidence, error) but **no requester/user identifier**.

`PredictionHistory.list(dataset_id=..., task=...)` filters **only** by optional
`dataset_id` and `task`; it applies **no user/actor filter**. Consequently,
`GET /ai-detection/predictions` returns the **global** prediction history: every
record stored by any user/request, visible to any authenticated caller holding
`network.view`. The optional `dataset_id`, `task`, and `search` query parameters
narrow the result by those fields only — they do not scope by user.

`GET /ai-detection/predictions/{id}` returns a single record by `prediction_id`
(globally, subject to the `network.view` permission on the route).

## Implications

- Any two authenticated users holding `network.view` can read the same global
  prediction history; one user cannot be excluded from another's predictions via
  this endpoint because records are not attributed to a user.
- The history contains prediction metadata and aggregate feature counts, not raw
  network packet contents (no source/destination IPs, ports, or payloads).
- Changing this to per-user scoping would require attributing records to a
  requester and filtering `list`/`get` by that actor — a behavior/storage change
  that is intentionally out of scope for this documentation pass.

## Related

- Writing predictions: `POST /api/v1/ai-detection/predict` and
  `/predict/batch` (also `network.view`), which append to the same global log.
- This documentation reflects current behavior and intentionally does not change it.
