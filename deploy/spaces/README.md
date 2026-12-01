---
title: Aegis Enterprise AI — Guided Buyer & Architecture Demo
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 8080
pinned: false
license: apache-2.0
short_description: Zero-Trust Enterprise AI Control Plane 6-Step Walkthrough
---

# Zero-Dollar ($0.00) Hugging Face Docker Space Deployment

Deploy the full 6-step **Aegis Guided Buyer & Operating-Partner Workbench (`/ui`)** on **Hugging Face Spaces Free CPU Basic (`2 vCPU / 16 GB RAM`, $0.00/month, no credit card required)**:

1. Create a new Space at `https://huggingface.co/new-space` selecting **Docker** -> **Blank** -> **CPU basic (Free)**.
2. Push this repository (`main`) with this frontmatter placed at the Space root `README.md` and `deploy/spaces/Dockerfile` copied to root `Dockerfile`:
   ```bash
   cp deploy/spaces/README.md /tmp/HF_SPACE_README.md
   git remote add hf https://huggingface.co/spaces/<YOUR_HF_USERNAME>/aegis-enterprise-ai
   ```
3. The Space boots the hardened rootless `demo-twin` stage (`UID 65532`) on port `8080` and serves `/ui` at `https://<YOUR_HF_USERNAME>-aegis-enterprise-ai.hf.space/ui`.
