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
[ARTEX](https://github.com/BaaRai/ARTEX) of 21 December 2026 (commit `521e0121694664128d6d6bde0832a51fe9b12a84`,
160 commits after v0.7.2).

- Copyright: Autumn-27 (original author) and the BaaRai/ARTEX contributors
- License: AGPL-3.0, see [`artex/LICENSE`](artex/LICENSE)
- Modified by the AutoAR project since December 2026: sign-in, model access and appearance follow AutoAR,
  and the image carries fewer tools. The git history of `artex/` shows every change; the commits named
  "Import ..." bring in the unmodified copies.

Its web app is built on a dashboard template, copyright (c) 2024 Mohammed Arham Khan, MIT license, see
[`artex/web/LICENSE`](artex/web/LICENSE).

## Norma

The hunt engine uses [Norma](https://github.com/BaaRai/Norma), an agent runtime by Autumn-27 and
contributors, as a Go dependency. License: Apache-2.0.
