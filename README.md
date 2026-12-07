# Distinguishing Port Knocking from Port Scanning with Temporal Features and Machine Learning

CSCE 765 - Network Security
Texas A&M University
Final Project

## 1. Project Overview

This project investigates using machine learning to classify three types of network traffic:

- Benign network activity
- Port scanning
- Port knocking

The objective is to evaluate whether packet-level temporal features are impactful in classifying port knocking and port scanning, including cases with overlapping traffic characteristics.

The evaluation uses separate real and synthetic datasets with shared feature definitions. Results are reported separately.

## 2. Experimental Environment

Traffic was collected in an isolated virtual network using two Ubuntu virtual machines:

- Attacker VM: traffic generation and packet capture
- Target VM: network services and traffic reception

The environment supported HTTP, HTTPS, SSH, SFTP, DNS, REST API, TCP and UDP transfers, and ICMP traffic.

## 3. Dataset

### 3.1 Benign Traffic

Benign traffic includes web browsing, file downloads, REST API requests, SSH activity, SFTP transfers, DNS queries, ICMP checks, bulk transfers, heartbeat requests, sensor polling, concurrent requests, health checks, retry and failover activity, and multi-service activity.

### 3.2 Scanning Traffic

Scanning captures include TCP SYN, TCP connect, UDP, ACK, FIN, NULL, and XMAS scanning, along with historical scanning cases involving fewer ports and slower traffic.

### 3.3 Port Knocking Traffic

The dataset includes 250 knocking captures, including TCP and UDP knocking traffic. Successful recognition does not imply that firewall access was granted.

## 4. Dataset Files

The final dataset archive is distributed through GitHub Releases.

Download CSCE765_Dataset_949.zip and extract it into the repository root.

The resulting data directory contains:

| File | Purpose |
|---|---|
| metadata.csv | Experiment labels, parameters, and provenance |
| features.csv | Machine learning feature dataset |
| capture_validation.csv | Final capture validation records |
| pcaps/ | Raw packet captures |
| SHA256SUMS.txt | Dataset integrity checksums |
| feature_extraction_skipped.csv | Records excluded from feature extraction |
| recognition/ | Recognition evidence for newer knocking captures |

## 5. Feature Extraction

The feature extraction pipeline processes raw PCAP files and generates 29 predictive features for each usable capture.

### Packet and connection features

- n_packets
- n_unique_ports
- n_syn
- n_attempts
- n_failed
- failed_ratio
- n_success

### Temporal features

- duration
- iat_mean
- iat_median
- iat_std
- iat_min
- iat_max
- iat_cv
- pkts_per_sec
- max_pkts_1s
- max_pkts_5s
- first_gap

### Port-related features

- frac_increasing_ports
- mean_port_gap
- frac_wellknown_ports
- port_entropy
- n_repeated_ports
- frac_consecutive_ports

### Protocol and flag features

- frac_tcp
- frac_udp
- frac_icmp
- frac_syn_only
- frac_other_flags

The feature dataset additionally contains four identification columns: run_id, label, group_id, and subtype.

## 6. Reproducibility

The repository supports verification of the released dataset and regeneration of its predictive features.

The archived captures are the authoritative source for reproducing the analysis. The repository does not provide an automated recreation of every historical collection experiment.

All necessary scripts are in the experiment directory.

### 6.1 Install Dependencies

Create a Python virtual environment:

```bash
python3 -m venv .venv-features
source .venv-features/bin/activate
pip install -r requirements-features.txt
```

### 6.2 Extract the Dataset

After downloading the dataset archive, extract it into the repository root

### 6.3 Verify Dataset Checksums

```bash
sha256sum -c data/SHA256SUMS.txt --quiet
```

### 6.4 Verify Dataset Integrity

```bash
python scripts/verify_dataset.py
```

The verification checks capture counts, record identifiers, class distributions, feature completeness, duplicate captures, and validation consistency.

### 6.5 Regenerate Features

```bash
mkdir -p run

python scripts/extract_pcap_features.py \
    --dataset data \
    --output run/regenerated_features.csv
```

Compare the regenerated features against the released feature dataset:

```python
import pandas as pd

original = pd.read_csv("data/features.csv")
regenerated = pd.read_csv("run/regenerated_features.csv")

original = original.sort_values("run_id").reset_index(drop=True)
regenerated = regenerated.sort_values("run_id").reset_index(drop=True)

pd.testing.assert_frame_equal(
    original,
    regenerated,
    check_dtype=False,
    check_exact=False,
    rtol=1e-9,
    atol=1e-12
)

print("Feature reproducibility: PASS")
```

### 6.6 Run Automated Tests

```bash
python -m unittest discover -s tests -v
```

### 6.7 Run Machine Learning Experiments

Install the additional notebook and analysis dependencies in the Python environment:

```bash
python -m pip install numpy pandas matplotlib scikit-learn ipykernel scapy
```

Open either notebook in VS Code or Jupyter using the environment as its kernel. Keep the notebooks in the repository root and run cells in order.

run portknock_and_portscan.ipynb inside google colab

upload metadata.csv, features.csv and extract_features.py before running the code