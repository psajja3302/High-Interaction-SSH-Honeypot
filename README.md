# SSH Honeypot Research: The Presence of Honeyfiles

A high-interaction SSH honeypot project investigating whether different categories of deceptive files (honeyfiles) influence attacker behavior on a compromised Linux system. 
Our team deployed four parallel honeypots, automated container provisioning and recycling with Bash, captured attacker activity through an SSH Man-in-the-Middle (MITM) service, 
and developed a Python pipeline to transform raw logs into structured data for statistical analysis.

**Collection period:** November 13 – December 7, 2026

## Project highlights

| Metric | Total |
| --- | ---: |
| Parallel honeypots | 4 |
| Experimental treatments | 4 |
| Honeypot runs | 5,531 |
| Collected log records | 213,655 |
| Final attack records | 5,391 |
| Unique IP addresses in final dataset | 123 |
| Authentication attempts | 10,065 |
| Successful logins (reported) | 5,391 |
| Interactive shell command records | 13,253 |
| Noninteractive shell command records | 4,020 |

**Key finding:** None of the twelve statistical tests identified a significant difference in session duration or command count across the four treatments. 
Repeated command patterns and reconnaissance activity suggested that much of the observed traffic was automated.

## Table of contents

- [Research Objective](#research-objective)
- [Experimental Design](#experimental-design)
- [System Architecture](#system-architecture)
- [Container Lifecycle Automation](#container-lifecycle-automation)
- [Data Collection](#data-collection)
- [Python Log Processing](#python-log-processing)
- [Collection Results](#collection-results)
- [Statistical Analysis](#statistical-analysis)
- [Findings and Limitations](#findings-and-limitations)
- [Technologies](#technologies)

## Research Objective

How does the presence of different categories of files, such as information/credential files, intellectual property/business data, and log/evidence files on a 
compromised system influence attacker behavior?

Unlike a low-interaction honeypot that primarily captures connection or authentication attempts, our environment provided real Ubuntu containers with OpenSSH, 
allowing us to observe activity after access. We measured attacker behavior through active session duration and the number of commands submitted.

## Experimental Design

| Treatment | Files present | Expected behavior |
| --- | --- | --- |
| Control | Ordinary background files without honeyfiles | Baseline for comparison |
| Credential | Synthetic credential-related files | Searching for access to other accounts or systems |
| Business-data | Synthetic intellectual property and business documents | Exploring potentially valuable organizational information |
| Logevidence | Synthetic logs and evidence of system activity | Examining or attempting to conceal evidence of activity |

The null hypothesis was that honeyfile type would not affect attacker behavior. Three alternative hypotheses predicted that credentials, business data, or log/evidence files, 
respectively, would have the greatest influence.

| Experimental element | Design |
| --- | --- |
| Independent variable | Honeyfile category |
| Dependent variable | Attacker behavior |
| Measurements | Active session duration and submitted command count |
| Constants | OS image, user accounts, filler files, resources, SSH entry method and network position |
| Constraints | Host log storage capacity and MITM process availability |

Each treatment had a 25% probability of selection during container initialization. Assignments were independent of attacker IP addresses, so returning sources could encounter 
different treatments.

## System Architecture

```mermaid
flowchart TD
    A[External SSH connections] --> B[Four public-facing IP addresses]
    B --> C[Four SSH MITM instances]
    C --> D[Four Ubuntu 20.04 containers]
    E[Bash lifecycle automation] --> D
    E --> F[Random treatment selection]
    F --> D
    C --> G[Host-side session logs]
    E --> G
    G --> H[Python log parser]
    H --> I[Combined CSV dataset]
    H --> J[Parsing warnings CSV]
    I --> K[Downstream behavioral analysis]
```

The diagram represents the logical architecture rather than an exact network topology. Four parallel container instances provided independent collection channels. 
Each instance used its own MITM configuration, internal address, and staging location. The Node.js-based SSH MITM component mediated interactions and generated authentication
and session telemetry. Bash scripts orchestrated the experiment, while the Python parser consolidated the resulting evidence.

## Container Lifecycle Automation

The four Bash scripts — [`full_recycle.sh`](full_recycle.sh), [`full_recycle2.sh`](full_recycle2.sh), [`full_recycle3.sh`](full_recycle3.sh), and [`full_recycle4.sh`](full_recycle4.sh) — run in parallel, each managing a separate honeypot instance. They automate the complete lifecycle from treatment selection to evidence collection and container removal.

```mermaid
flowchart TD
    A[Randomly select treatment] --> B[Create timestamped log directory]
    B --> C[Clear previous staging data]
    C --> D[Provision and configure fresh container]
    D --> E[Start SSH MITM monitoring]
    E --> F[Observe authenticated session]
    F --> G{Session ended?}
    G -- No --> F
    G -- Yes --> H[Stop monitoring and archive logs]
    H --> I[Delete container and clean up processes]
    I --> A
```

| Step | Lifecycle Stage | Description |
| --- | --- | --- |
| 1 | Treatment selection | Randomly choose one of the four file configurations for the next run. |
| 2 | Log initialization | Create a timestamped directory to associate collected evidence with the run. |
| 3 | Staging cleanup | Clear temporary data from the previous session. |
| 4 | Container provisioning | Create a fresh Ubuntu container, configure SSH and networking, and populate its filesystem with background and treatment-specific files. |
| 5 | MITM initialization | Start the corresponding SSH MITM process in GNU Screen. |
| 6 | Session monitoring | Observe activity until disconnection or the eight-minute session limit |
| 7 | Evidence archival | Stop monitoring and transfer collected logs, treatment metadata and termination reason to host storage. |
| 8 | Teardown | Remove the container and associated processes. |
| 9 | Recycling | Repeat the lifecycle with a newly randomized treatment. |

### Monitoring and Recovery

The team used a rotating daily monitoring schedule to check process availability and ongoing log collection. When MITM processes failed, the documented recovery workflow used
`stop_processes.sh` and a host reboot. A cron job configured to run at boot restarted the four recycling scripts. The shutdown script is intended for cleanup; the existing 
version has known command and session-target issues and was not retested for this README.

## Data Collection

Each cycle produces a timestamped directory identified by its container name. The following illustrates the expected archived structure:

```text
logs/
└── YYYYMMDD_HHMMSS_<container_name>/
    ├── config
    ├── leave_reason
    ├── attempts.log
    ├── logins.log
    ├── container.log
    └── sessions/
        └── sessions/
            └── *.gz
```

| Artifact | Information captured |
| --- | --- |
| `config` | Randomly selected treatment |
| `leave_reason` | Session termination reason |
| `attempts.log` | Authentication attempt records |
| `logins.log` | Successful login records and session identifiers |
| `container.log` | MITM event stream, including connection, authentication, shell, command and keystroke events |
| `sessions/sessions/*.gz` | Compressed session recordings expected by the parser |

Authentication artifacts may be directories containing individual log files rather than single files. Storing evidence on the host allows the collected telemetry to remain 
available after the corresponding container is removed. This does not establish tamper-proof or independently verified evidence storage.

## Python Log Processing

[`parse_all_honeypots.py`](parse_all_honeypots.py) uses the Python standard library to convert archived evidence into a combined event-level CSV. It does not require third-party
Python packages.

### Processing Stages

1. **Discover runs:** Identify timestamped directories matching the expected naming convention; skip symbolic-link run directories.
2. **Normalize metadata:** Read the treatment and termination reason, standardize the business treatment label, and emit a metadata record even for empty runs.
3. **Parse authentication records:** Read semicolon-delimited attempt and successful-login records from either individual files or directories.
4. **Reconstruct MITM events:** Use regular expressions to recognize event headers and attach continuation lines to their preceding event.
5. **Classify activity:** Distinguish connections, authentication, container access, shell activity, noninteractive execution, keystrokes, and other events.
6. **Associate context:** Track connection numbers, observed IP addresses, and available SSH client identifiers; extract command text without executing it.
7. **Index recordings:** Record compressed session filenames, identifiers, and file sizes without decompressing their contents.
8. **Export evidence:** Write the combined CSV and a separate warnings CSV, then print record counts by event type.

### Attack-level Aggregation

A separate Python analysis script in Google Colab converted event-level records into attack-level observations. This was distinct from the repository's log parser.

- Calculated active duration using container-access and connection-termination timestamps, with fallback timestamps when necessary.
- Split chained commands while accounting for quoted text, escaped characters and comments.
- Excluded designated IP ranges and records missing essential information.
- Created subsets for valid durations, sessions excluding timeouts, and the first recorded attack per unique IP address.

## Collection Results

Of 5,531 collected runs, 5,421 contained an attacker-lock event and were classified as initial attack records. Another 30 records were excluded during filtering, leaving 5,391
attacks for analysis.

| Treatment | Final attacks | Share |
| --- | ---: | ---: |
| Control | 1,314 | 24.37% |
| Credential | 1,410 | 26.15% |
| Business-data | 1,308 | 24.26% |
| Logevidence | 1,359 | 25.21% |
| **Total** | **5,391** | **100%** |

The distribution was relatively balanced, consistent with randomized treatment selection. Percentages are rounded.

### Run Termination

| Reason | Runs |
| --- | ---: |
| Attacker disconnected | 5,370 |
| Session time limit | 27 |
| Interrupted | 48 |
| Missing termination reason | 86 |
| **Total** | **5,531** |

The 86 runs with missing termination reasons were retained in the initial dataset. IP addresses represent network sources, not necessarily individual attackers, and submitted 
commands represent attempted actions rather than confirmed executions.

## Statistical Analysis

Google Colab File: https://colab.research.google.com/drive/1V026eCDzEGjB-Av8-r18LJp57TB8wrW_?usp=sharing

We compared session duration and command counts across treatments using six dataset variations. To reduce the influence of frequently recurring sources, we repeated comparisons
using the first recorded attack from each of the 123 unique IP addresses. Duration tests were also repeated excluding timeouts.

Kolmogorov–Smirnov tests indicated that duration data were generally non-normal. Consequently, Kruskal–Wallis was the primary statistical test, with one-way ANOVA reported for 
completeness. The significance threshold was 0.10.

| Dataset | ANOVA p-value | Kruskal–Wallis p-value |
| --- | ---: | ---: |
| Active time, all attacks | 0.210 | 0.466 |
| Active time, excluding timeouts | 0.204 | 0.447 |
| Active time, unique IPs | 0.446 | 0.903 |
| Active time, unique IPs excluding timeouts | 0.431 | 0.921 |
| Command count, all attacks | 0.146 | 0.210 |
| Command count, unique IPs | 0.361 | 0.524 |

None of the twelve tests reached statistical significance, so no post hoc tests were required. We failed to reject the null hypothesis.

### Command Activity by Treatment

| Treatment | Mean commands (all attacks) | Mean commands (first attack per IP) |
| --- | ---: | ---: |
| Control | 3.69 | 3.92 |
| Credential | 3.89 | 1.94 |
| Business-data | 3.39 | 1.52 |
| Logevidence | 3.40 | 3.32 |

The median attack submitted one command in every treatment. Command counts clustered around 0, 1, 17, 23 and 26 across configurations. Of 786 attacks submitting at least 
17 commands, 610 originated from four IP addresses. These patterns, alongside the reconnaissance commands reviewed, suggest substantial automated activity.

## Findings and Limitations

The experiment did not establish a measurable effect of honeyfile category on session duration or command count. This does not establish that honeyfiles are ineffective 
against human attackers: automated sessions may follow predetermined command sequences regardless of filesystem contents.

The project also demonstrated the ability to automate repeated high-interaction experiments and process more than 200,000 heterogeneous log records into a traceable dataset.

### Limitations and Future Improvements

- Distinguish likely human sessions from bots using command timing, typing cadence and repeated sequences.
- Measure direct honeyfile access rather than relying only on duration and command counts.
- Categorize commands by behavior, such as credential discovery and log tampering.
- Evaluate sticky IP-based assignment to reduce cross-treatment exposure from returning sources.
- Improve operational resilience: the deployment used local storage without dedicated backups, and MITM failures required monitoring and recovery. No experiment-specific
  firewall rules were implemented.

## Technologies

| Area | Technologies and Concepts |
| --- | --- |
| Infrastructure | Linux, Ubuntu 20.04, LXC/LXD-style container management |
| Networking | SSH, TCP connection monitoring, static addressing, NAT |
| Automation | Bash, GNU Screen, signal handling, process lifecycle management |
| Monitoring | Node.js-based SSH MITM component, authentication and session logging |
| Data engineering | Python, Regex, CSV, pathlib, structured event classification |
| Cybersecurity | Deception technology, attacker behavior analysis, anti-forensics, evidence preservation |
| Research | Randomized treatments, controlled comparisons, data quality assessment |

## References

- Yuill et al. (2004). [Honeyfiles: Deceptive files for intrusion detection](https://ieeexplore.ieee.org/document/1437806).
- Barron & Nikiforakis (2017). [Picky attackers: Quantifying the role of system properties on intruder behavior](https://doi.org/10.1145/3134600.3134614).
- Timmer et al. (2024). [Honeyfile camouflage: Hiding fake files in plain sight](https://doi.org/10.1145/3660354.3660355).
