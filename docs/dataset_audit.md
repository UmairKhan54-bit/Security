# Dataset Audit and CSV Contract

## Default synthetic dataset
The application generates deterministic synthetic records in memory (seed 42 by default), with 1,200 rows by default and a constructed attack class of approximately 22%. Feature distributions are intentionally different to exercise the UI and ML pipeline.

This is not captured network traffic, independently labeled data, or a representative threat corpus. Metrics on it must not be presented as real-world detection performance.

## Required CSV columns
| Column | Type | Meaning |
|---|---|---|
| duration_sec | numeric | Flow duration in seconds |
| src_bytes | numeric | Bytes from source to destination |
| dst_bytes | numeric | Bytes from destination to source |
| requests_per_min | numeric | Request rate per minute |
| error_rate | numeric | Error proportion, expected 0–1 |
| protocol | categorical | Protocol label such as tcp, udp, icmp |
| service | categorical | Service label such as http, dns, ssh |
| is_attack | binary | 0 normal, 1 attack |

Invalid target labels are removed. Infinite numeric values become missing and are imputed within training pipelines. Missing categorical values are represented as unknown. Both target classes and at least 40 valid labeled rows are required by the application.

## Audit checklist before using real data
1. Record the official dataset URL and publisher.
2. Verify the license and terms; do not assume redistribution or processing rights.
3. Record access date, exact version, row count, feature count, target definition, and class counts.
4. Audit missing values, duplicates, invalid values, and preprocessing.
5. Check whether hosts, sessions, or time windows cross train/test splits and create leakage.
6. Identify features that directly encode target labels or the label-generation process.
7. Remove or protect IP addresses, identifiers, payloads, credentials, and other sensitive fields.
8. Document all filtering, sampling, transformations, and limitations.

Public datasets such as NSL-KDD or UNSW-NB15 may be evaluated after verifying official source terms. Prefer temporal or group-aware splitting where records from the same host/session could otherwise occur in both partitions.
