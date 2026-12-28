# Notices

## AutoAR

Copyright (c) 2025-2026 h0tak88r

AutoAR is licensed under the GNU Affero General Public License, version 3 (AGPL-3.0). The full text is
in [LICENSE](LICENSE).

If you change AutoAR and let others use it over a network, section 13 of the license asks you to offer
them the source code of your version.

Releases up to and including v6.2.1 were published under the MIT license and stay available under it.

## Hunt engine: ARTEX

The directory [`artex/`](artex/) and the container image `autoar-hunt` hold a modified copy of
[ARTEX](https://github.com/BaaRai/ARTEX) of 22 December 2026 (commit `2338f72fc146c3f50eaf97ef935900c2418b7dd1`,
304 commits after v0.7.2).

- Copyright: Autumn-27 (original author) and the BaaRai/ARTEX contributors
- License: AGPL-3.0, see [`artex/LICENSE`](artex/LICENSE)
- Modified by the AutoAR project since December 2026: sign-in, model access and appearance follow AutoAR,
  and the image carries fewer tools. [`artex/AUTOAR_CHANGES.md`](artex/AUTOAR_CHANGES.md) lists the changes and the git
  history of `artex/` shows every one; [`artex/UPSTREAM`](artex/UPSTREAM) holds the id of the original's commit.

Its web app is built on a dashboard template, copyright (c) 2024 Mohammed Arham Khan, MIT license, see
[`artex/web/LICENSE`](artex/web/LICENSE).

## Mobile auditors

The three tabs of the Mobile page are changed copies of tools by
[Sandeep Wawdane](https://github.com/thecybersandeep):

- [APK Auditor](https://github.com/thecybersandeep/apkauditor), in [`internal/api/ui/apkauditor/`](internal/api/ui/apkauditor/)
- [IPA Auditor](https://github.com/thecybersandeep/ipaauditor), in [`internal/api/ui/ipaauditor/`](internal/api/ui/ipaauditor/)
- [ADB Auditor](https://github.com/thecybersandeep/adbauditor), in [`internal/api/ui/adbauditor/`](internal/api/ui/adbauditor/)

Copyright (c) 2026 Sandeep Wawdane. License: CC BY-NC-ND 4.0, see the `LICENSE` file in each directory; AutoAR's
AGPL-3.0 does not cover them. Changed for AutoAR: the dashboard's look and themes, more secret patterns
and a few fixes, without the stand-alone web sites around them.

## Norma

The hunt engine uses [Norma](https://github.com/BaaRai/Norma), an agent runtime by Autumn-27 and
contributors, as a Go dependency. License: Apache-2.0.

## External programs

The external programs on the Programs page are read from [bug-bounties](https://github.com/Lissy93/bug-bounties)
(bug-bounties.as93.net) by Alicia Sykes. License: MIT. AutoAR carries none of its data; it asks for it once a day.
