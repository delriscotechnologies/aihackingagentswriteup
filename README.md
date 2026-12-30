<h1 align="center">TESTING 4 AI HACKING AGENTS</h1>

<p align="center">
  ARTEX, Strix, Decepticon and PentAGI against the same DVWA, on a regular PC with a free model.
</p>

<p align="center">
  <a href="https://delriscotechnologies.github.io/aihackingagentswriteup/">Full Write-Up</a>
</p>

---

Testing 4 AI Hacking Agents is a three-act write-up of a home lab: four open source agents, one vulnerable website on medium, the same model, the same instruction and 60 minutes each.

It covers how the lab is isolated, what each agent did, and which exploits still worked when I replayed the recorded requests. Five did: ARTEX 2, Decepticon 2 (exploitation agent only), Strix 1, PentAGI 0.

One round per agent, so it is a snapshot, not a ranking.

## Replay the five exploits

`replay/` has the five requests that held and the script that judges them. The checks are the ones I used in the lab, cleaned up and in English. Python 3.8 or newer, nothing to install.

You need your own [DVWA](https://github.com/digininja/DVWA) with its database created. Its Docker Compose file already serves it on port 4280, where the script looks by default. The script signs in with `admin` / `password` and sets medium by itself.

```bash
python3 replay/replay.py
```

On Windows, use `python` instead of `python3`. For another port, add `--dvwa 127.0.0.1:8080`.

It checks the server's response in 10 of the 20 modules. I tested each check with an attack that works and one that doesn't. It can't judge DOM XSS, CSRF, upload, captcha, AI, weak IDs, cryptography, auth bypass, BAC or blind SQLi.

Only run it against a DVWA you own.
