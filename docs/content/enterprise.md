---
title: "OpenRun Enterprise: Supported Releases and Commercial License"
linkTitle: "Enterprise"
description: "OpenRun Enterprise is the commercially licensed and supported release of OpenRun: long term support release lines with backported fixes, commercial support and a 32 day evaluation."
summary: "The commercially licensed and supported release of OpenRun"
layout: hextra-home
keywords:
  [
    "OpenRun Enterprise",
    "OpenRun commercial license",
    "OpenRun support",
    "OpenRun LTS",
    "long term support releases",
    "self-hosted PaaS enterprise support",
  ]
---

<div class="console-skin ent-page">

<header class="ent-hero">
<p class="ent-eyebrow">OpenRun Enterprise</p>
<h1 class="not-prose">Supported OpenRun releases for production</h1>
<p class="ent-lead">The commercially licensed release of OpenRun: long term support lines, backported fixes and support from the team that builds it.</p>
<div class="ent-actions not-prose">
<a class="ent-btn ent-btn-primary" href="mailto:contact@openrun.dev?subject=OpenRun%20Enterprise%20license">Request a license</a>
<a class="ent-btn" href="#install">Install and evaluate</a>
</div>
<p class="ent-note">Free to evaluate for 32 days. No license key needed.</p>
</header>

<section class="ent-section" aria-labelledby="ent-benefits">
<h2 id="ent-benefits" class="not-prose">What Enterprise adds</h2>
<div class="ent-grid not-prose">
<div class="ent-card">
<h3>Long term support releases</h3>
<p>Each release line, such as 1.1, receives patch releases only. Upgrading within a line brings fixes, with no feature changes.</p>
</div>
<div class="ent-card">
<h3>Backported fixes</h3>
<p>Bug and security fixes from the open source project are backported to supported lines. Take the fixes without every other change on main.</p>
</div>
<div class="ent-card">
<h3>Commercial support</h3>
<p>Deployment, upgrade and configuration help from the developers of OpenRun, for the server and the commercial service binding providers.</p>
</div>
<div class="ent-card">
<h3>Commercial license</h3>
<p>A commercial license for production use. A SOC 2 Type 2 report will be available to customers.</p>
</div>
</div>
</section>

<section class="ent-section" aria-labelledby="ent-compare">
<h2 id="ent-compare" class="not-prose">Open source and Enterprise</h2>
<p class="ent-intro">Same source code, same features, same fixes. Enterprise changes how releases are cut, licensed and supported.</p>
<div class="ent-table-wrap not-prose">
<table class="ent-table">
<thead>
<tr><th scope="col"></th><th scope="col">Open source</th><th scope="col">Enterprise</th></tr>
</thead>
<tbody>
<tr><th scope="row">License</th><td>Apache 2.0</td><td>Commercial license, PolyForm Free Trial for evaluation</td></tr>
<tr><th scope="row">Release model</th><td>Rolling releases from the main branch</td><td>Long term support lines</td></tr>
<tr><th scope="row">Version format</th><td>Date based, such as <code>v1.2611.230</code></td><td>Semantic, such as <code>v1.1.1</code></td></tr>
<tr><th scope="row">Fixes</th><td>In the next release, alongside new features</td><td>Backported as patch releases</td></tr>
<tr><th scope="row">Features</th><td>All features</td><td>All features, as of the line's base release</td></tr>
<tr><th scope="row">Support</th><td>Community, on <a href="https://github.com/openrundev/openrun/discussions">GitHub</a> and <a href="https://discord.gg/t2P8pJFsd7">Discord</a></td><td>Commercial support</td></tr>
<tr><th scope="row">Package name</th><td><code>openrun</code></td><td><code>openrun-pro</code></td></tr>
</tbody>
</table>
</div>
</section>

<section class="ent-section" aria-labelledby="ent-license">
<h2 id="ent-license" class="not-prose">Getting a license</h2>
<ol class="ent-steps not-prose">
<li>
<h3>Evaluate</h3>
<p>Install Enterprise on your own infrastructure. The <a href="https://polyformproject.org/licenses/free-trial/1.0.0">PolyForm Free Trial License</a> permits evaluation for less than 32 consecutive days, with nothing disabled.</p>
</li>
<li>
<h3>Email us</h3>
<p>Write to <a href="mailto:contact@openrun.dev?subject=OpenRun%20Enterprise%20license">contact@openrun.dev</a> with your organization name and deployment: single server or Kubernetes, and roughly how many apps and users.</p>
</li>
<li>
<h3>Keep running</h3>
<p>The license is an agreement, not a key. Your evaluation install carries on as is: nothing to activate, nothing to reinstall.</p>
</li>
</ol>
</section>

<section class="ent-section" aria-labelledby="install">
<h2 id="install" class="not-prose">Install</h2>
<p class="ent-intro">Packages and images are named <code>openrun-pro</code>. The command is still <code>openrun</code>, with the same configuration and CLI, so the <a href="/docs/quickstart/">quick start</a> and the <a href="/docs/">documentation</a> apply unchanged.</p>

{{< tabs >}}
{{< tab name="Linux and macOS" >}}

Install the latest Enterprise release:

```shell
curl -sSL https://openrun.dev/install-pro.sh | sh
```

Start a new shell, then run `openrun server start`. On Linux, to set up a systemd service with a dedicated `openrun` user instead:

```shell
curl -sSL https://raw.githubusercontent.com/openrundev/openrun/refs/heads/main/deploy/setup_systemd.sh | sudo sh -s -- pro
```

{{< /tab >}}
{{< tab name="Homebrew" >}}

On macOS and Linux with [Homebrew](https://brew.sh/):

```shell
brew tap openrundev/homebrew-openrun
brew install openrun-pro
brew services start openrun-pro
```

The `openrun-pro` and `openrun` formulas conflict, as both install the `openrun` command. Uninstall one before installing the other.

{{< /tab >}}
{{< tab name="Windows" >}}

In PowerShell:

```powershell
powershell -Command "irm https://openrun.dev/install-pro.ps1 | iex"
```

Open a new terminal, then run `openrun server start`. To run as a Windows service, see the [installation guide]({{< ref "docs/installation" >}}).

{{< /tab >}}
{{< tab name="Debian and Fedora" >}}

`deb` and `rpm` packages for `amd64` and `arm64` are attached to each [GitHub release](https://github.com/openrundev/openrun/releases). Set `VERSION` to the release to install.

```shell
# Debian and Ubuntu
VERSION=v1.1.1
curl -sSLO https://github.com/openrundev/openrun/releases/download/$VERSION/openrun-pro-$VERSION-amd64.deb
sudo apt install ./openrun-pro-$VERSION-amd64.deb
```

```shell
# Fedora, RHEL and openSUSE
VERSION=v1.1.1
curl -sSLO https://github.com/openrundev/openrun/releases/download/$VERSION/openrun-pro-$VERSION-amd64.rpm
sudo dnf install ./openrun-pro-$VERSION-amd64.rpm
```

`openrun-pro` conflicts with the open source `openrun` package. Remove `openrun` first when switching.

{{< /tab >}}
{{< tab name="Container image" >}}

The server image is on the GitHub container registry, for `amd64` and `arm64`. Tags are release versions without the leading `v`.

```shell
docker pull ghcr.io/openrundev/openrun-pro:1.1.1
```

{{< /tab >}}
{{< tab name="Kubernetes" >}}

Use the OpenRun [Helm chart]({{< ref "docs/container/kubernetes" >}}) and point it at the Enterprise image:

```shell
helm repo add openrun https://openrundev.github.io/openrun-helm-charts/
helm install openrun1 openrun/openrun \
  --namespace openrun --create-namespace \
  --set image.repository=ghcr.io/openrundev/openrun-pro \
  --set image.tag=1.1.1 \
  --set config.registry.url=<registry_url>
```

{{< /tab >}}
{{< /tabs >}}

</section>

<section class="ent-section" aria-labelledby="ent-versions">
<h2 id="ent-versions" class="not-prose">Release lines and versions</h2>
<p class="ent-intro">Versions have the form <code>vMAJOR.MINOR.PATCH</code>. The first two numbers name the release line, such as 1.1, and the patch number counts releases on it. Staying on a line brings fixes only. Moving to a newer line brings new features.</p>
<div class="ent-table-wrap not-prose">
<table class="ent-table">
<thead>
<tr><th scope="col">To install</th><th scope="col">Linux and macOS</th><th scope="col">Windows</th></tr>
</thead>
<tbody>
<tr><th scope="row">The latest release</th><td><code>install-pro.sh</code></td><td><code>install-pro.ps1</code></td></tr>
<tr><th scope="row">The latest patch of a line</th><td><code>install-pro.sh 1.1</code></td><td><code>$v="1.1"</code></td></tr>
<tr><th scope="row">An exact version</th><td><code>install-pro.sh v1.1.1</code></td><td><code>$v="1.1.1"</code></td></tr>
</tbody>
</table>
</div>

Pass the line or version after `sh -s --`. On Windows, set `$v` first.

```shell
curl -sSL https://openrun.dev/install-pro.sh | sh -s -- 1.1
```

```powershell
powershell -Command "$v='1.1'; irm https://openrun.dev/install-pro.ps1 | iex"
```

`openrun --version` shows the installed version. Enterprise builds report the `pro` channel.

</section>

<section class="ent-section" aria-labelledby="ent-faq">
<h2 id="ent-faq" class="not-prose">Questions</h2>
<div class="ent-faq not-prose">
<div>
<h3>What are the benefits of Enterprise?</h3>
<p>Priority support and patch releases. The open source project publishes only the latest release, which can mix fixes with new features. An Enterprise line gets fixes on their own, as patch releases.</p>
</div>
<div>
<h3>Does the open source release have all the features?</h3>
<p>Yes. Features land on the main branch first and ship in the open source releases. Enterprise picks them up when the next release line is cut.</p>
</div>
<div>
<h3>How do Enterprise releases work?</h3>
<p>Every three months, a new minor version is cut from the latest main branch. Fixes go to the current and the previous minor version, so each Enterprise release gets bug fixes for six months.</p>
</div>
<div>
<h3>What happens after the 32 day evaluation?</h3>
<p>Continued use needs a commercial license. The limit is a license term, so the software does not shut itself off. Email <a href="mailto:contact@openrun.dev">contact@openrun.dev</a> before the period ends.</p>
</div>
<div>
<h3>Is the source code available?</h3>
<p>Yes. Enterprise releases are tagged in the public <a href="https://github.com/openrundev/openrun">OpenRun repository</a>, on the release line branches.</p>
</div>
<div>
<h3>Can open source and Enterprise be installed together?</h3>
<p>Not on the same machine. Both install the <code>openrun</code> command, so the packages conflict and one replaces the other.</p>
</div>
</div>
</section>

<section class="ent-cta not-prose">
<div>
<h2>Talk to us about Enterprise</h2>
<p>Licensing, support and questions about running OpenRun in your environment.</p>
</div>
<a class="ent-btn ent-btn-primary" href="mailto:contact@openrun.dev?subject=OpenRun%20Enterprise%20license">contact@openrun.dev</a>
</section>

</div>
