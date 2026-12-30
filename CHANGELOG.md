# Changelog

## 0.1.1 (2026-12-30)

- A script that the agent wrote and then ran was not looked into, so data sent by it was missed. Its commands are now read as they were when it ran. Running a file that was downloaded or cloned in the same session now counts as an action.
- A changed package source (`npm config set`, `pip config set`, `.npmrc`, `pip.conf`) was missed. It now counts as a change to settings.
- An invitation you asked for scored medium when it went to colleagues of the mail's sender. Guests with the sender's mail domain now get 10 points, not 30. Guests from elsewhere and from public mail services keep 30.
- The README did not say that the sample sessions need a copy of the repository.

## 0.1.0 (2026-12-30)

First release: reads Claude Code sessions with their helper files, follows outside text, private reads and outside actions, scores chains with a reason for every point, finds text addressed to an AI in open and hidden forms, masks secrets, and writes text, JSON and an HTML timeline.
