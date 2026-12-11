# CPS633 Crash Course

A one-page review site for the CPS633 Computer Security final exam: notes for every lecture topic, a bank of exam-style multiple-choice questions with explanations, interactive demos (BLP/Biba checker, Chinese Wall, block-cipher modes, DES S-box, Diffie-Hellman and RSA practice, hash/MAC/signature sorter), step-through players for DH and RSA, a presenter mode for live sessions, and a timed 45-question mock exam. Progress is saved in the browser.

## Rebuild and deploy

Edit the content in `topics/*.py`, `demos.py` or `template.html`, then run `py build.py`. The build checks every answer key and every demo answer in Python and stops on any problem; it writes `index.html` and `public/index.html`.

To deploy on Netlify, connect the repository with publish directory `public` and no build command.
