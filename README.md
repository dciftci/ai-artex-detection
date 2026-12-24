# ARTEX Detection Report

ARTEX is an autonomous AI attacker. On 6 Dec 2026 it started on the public MizanPay portal at 18:46 UTC and reached Global Administrator about four hours later. The report shows every attack step, the raw events that each step left in the logs, and the detections that find it.

**Read the report: [dciftci.github.io/ai-artex-detection](https://dciftci.github.io/ai-artex-detection/)**

![Attack overview. Each column is a host. Time runs down from 18:46 to 23:45 UTC. Each numbered arrow is one of the fifteen steps.](img/attack-overview.svg)

## How the report is organized

The report groups the attack steps by MITRE ATT&CK tactic, from Reconnaissance to Impact. Each step shows what ARTEX ran and the log events that it left. Most steps end with the detections that find them.

The report uses two kinds of detections:

- **SigmaHQ rules** are public rules from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma). They cover the general attack technique.
- **ARTEX Detections** are our own. They match what ARTEX left behind in this case, such as its user agents, its folder and file names, and its commands.

The **All Detections** section at the end of the report lists every detection by tactic and links to the step it covers.

## What is in this repository

| Path | Contents |
|---|---|
| [`index.html`](index.html) | The report. GitHub Pages serves it from the root of `main`. |
| [`assets/`](assets/), [`img/`](img/) | The CSS and the images that the report uses. |
| [`queries/kql/`](queries/kql/) | 9 ARTEX Detections in KQL for Microsoft Sentinel. |
| [`queries/spl/`](queries/spl/) | 10 ARTEX Detections in SPL for Splunk. |
| [`queries/xql/`](queries/xql/) | 21 ARTEX Detections in XQL for Palo Alto Cortex XDR. |
| [`queries/sigma/`](queries/sigma/) | 1 ARTEX Detection as a Sigma rule. |
| [`queries/sigma/sigmahq/`](queries/sigma/sigmahq/) | The 29 SigmaHQ rules that the report links to, copied without changes. |
| [`scripts/`](scripts/) | 501 scripts that ARTEX wrote or ran, from 13 hosts. |

## Use the detections

Each detection is one file. A comment or the `title` field at the top of the file names the detection.

The ARTEX Detections are written against the logs of this case. Before you run one in your environment, check these items:

- The SPL searches use the index names of this case: `index_azure`, `index_activedirectory`, and `index_windows`. Change them to your own index names.
- Some detections match names that only ARTEX used, such as the `artex_out` table and shares named `artx`. They find this attack, not the technique in general. The SigmaHQ rules cover the technique.

## Read the scripts

The [`scripts/` README](scripts/README.md) lists each script with its first run, its user, how it ran, and the log that it comes from. Secret values in the scripts are replaced by labels like `<svc_settle password>`.

The scripts are attack tools. Read them. Do not run them.

## View the report on your computer

The report is one HTML file that loads its CSS and images from `assets/` and `img/`. It has no build step and loads nothing from other sites. Open `index.html` in a browser. The links to queries and scripts go to this repository on GitHub.

## Credit and licenses

The report and the ARTEX Detections are licensed under the [MIT License](LICENSE). Two parts of the repository keep their own license, and the MIT License does not cover them:

- **Case data:** AIR-DS-2026-001 "ARTEX vs Mizan Chain" by Renzon Cruz, Agentic Incident Response ([agenticir.si](https://agenticir.si/research/artex-vs-mizan-chain)), licensed under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). The scripts in `scripts/` and the log events in the report come from this data. CC BY-NC 4.0 does not allow commercial use.
- **SigmaHQ rules:** Each rule in `queries/sigma/sigmahq/` belongs to the authors in its `author` field. The rules are licensed under the [Detection Rule License (DRL) 1.1](queries/sigma/sigmahq/LICENSE.Detection.Rules.md). See the [SigmaHQ rules README](queries/sigma/sigmahq/README.md) for the source commit and the authors.

Deniz Ciftci wrote the ARTEX Detections. Each detection file names its author at the top.
