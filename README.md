<div align="center">

# htb-labs

**Detailed writeups and documentation for Hack The Box labs, published once they retire.**
</div>

---

## About This Repository

This repository is my personal collection of writeups for Hack The Box labs, with a heavy focus on **Sherlocks**.

### How I work

- **I only play ACTIVE labs.** I don't like doing labs that are already retired, so I solve them while they're still live on the platform.
- **I only publish after retirement.** A writeup goes up here the moment its lab retires, never before. This keeps the repo within HTB's rules and keeps the challenge fair for everyone still solving it.
- **Sherlocks are my main focus.** They're where I spend most of my time, building real defensive skills in DFIR, threat hunting, threat intelligence, and malware analysis.
- **I also do CTFs (mostly retired ones).** The goal here is to learn the attacker mindset. Understanding how an attacker thinks makes me better at spotting what they leave behind.

---

## Quick Links

### Sherlocks

#### Threat Intelligence

| Lab | Difficulty | Solve Date | Writeup |
| :--- | :---: | :---: | :---: |
| **FortySeven-1** | Very Easy | 08/02/2026 | [Read →](Sherlocks/FortySeven-1/README.md) |
| **KitsuneHook** | Easy | 08/05/2026 | [Read →](Sherlocks/KitsuneHook/README.md) |

#### DFIR

| Lab | Difficulty | Solve Date | Writeup |
| :--- | :---: | :---: | :---: |
| **Baggage** | Very Easy | 08/16/2026 | **Still Active** |
| **Fruitzy** | Easy | 08/17/2026 | [Read →](Sherlocks/Fruitzy/README.md) |
| **LogForge** | Medium | 09/07/2026 | [Read →](Sherlocks/LogForge/README.md) |
| **Phantom** | Easy | 09/14/2026 | **Still Active** |
| **CAMouflage** | Easy | 09/20/2026 | [Read →](Sherlocks/CAMouflage/README.md) |
| **Opportunist** | Medium | 10/04/2026 | [Read →](Sherlocks/Opportunist/README.md) |
| **WhaleSecret** | Medium | 10/17/2026 | **Still Active** |
| **PhantomBundle** | Hard | 10/19/2026 | **Still Active** |
| **Arcadia'sCompromise** | Hard | 10/20/2026 | **Still Active** |
| **Kraken** | Medium | 10/22/2026 | [Read →](Sherlocks/Kraken/README.md) |
| **ShellForSell** | Easy | 10/23/2026 | **Still Active** |
| **CorpDown-2** | Hard | 10/25/2026 | [Read →](Sherlocks/CorpDown-2/README.md) |
| **SaSync** | Medium | 10/31/2026 | **Still Active** |
| **VelvetThrone** | Hard | 11/05/2026 | **Still Active** |
| **Chameleon** | Medium | 11/07/2026 | **Still Active** |
| **CVenom** | Medium | 11/13/2026 | **Still Active** |
| **Assistant** | Very Easy | 11/19/2026 | **Still Active** |
| **Stonks** | Insane | 11/21/2026 | **Still Active** |
| **Broken Tab** | Medium | 12/4/2026 | **Still Active** |

#### Threat Hunting

| Lab | Difficulty | Solve Date | Writeup |
| :--- | :---: | :---: | :---: |
| **TaskForce** | Easy | 10/09/2026 | [Read →](Sherlocks/TaskForce/README.md) |

#### Malware Analysis

| Lab | Difficulty | Solve Date | Writeup |
| :--- | :---: | :---: | :---: |
| **PhantomRing** | Very Easy | 08/02/2026 | **Still Active** |

### CTFs

| Machine | Difficulty | Solve Date | Writeup |
| :--- | :---: | :---: | :---: |
| **Cap** | Easy | N/A | [Read →](CTFs/Cap) |
| **Enigma** | Easy | 11/24/2026 | **Still Active** |

---

## Main Tools

| Tool | Used for |
| :--- | :--- |
| [**Volatility 3**](https://github.com/volatilityfoundation/volatility3) | Memory forensics |
| [**Autopsy**](https://www.autopsy.com/) | Disk image analysis |
| [**Exterro FTK**](https://www.exterro.com/ftk-imager) | Mounting evidence |
| [**Wireshark**](https://www.wireshark.org/) | Network forensics |
| [**EZTools**](https://ericzimmerman.github.io/) (Eric Zimmerman's Tools) | Parsing artifacts |

---

## Repository Structure

```
htb-labs/
├── Sherlocks/        # Sherlock writeups
│   ├── lab1/
│   └── lab2/
│   └── and more...
├── CTFs/             # Machine writeups
│   └── machine1/
│   └── machine2/
│   └── and more...
├── LICENSE
└── README.md
```

---

## Writeup Format

Each Sherlock writeup follows the same layout:

1. **Investigation details**: category, difficulty and solve date
2. **Scenario overview**: the lab's premise
3. **Task-by-task walkthrough**: the question, how I found the answer, a screenshot, and the final answer

---

## Disclaimer

These writeups are for **educational purposes only** and are published after the labs have retired, in line with Hack The Box's content policy. Please try the labs yourself first. Struggling through them is where the real learning happens.