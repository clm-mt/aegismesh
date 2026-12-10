#!/usr/bin/env python3
"""Headless Firefox + the KeyWitness add-on against the live demo.
Checks: the real site loads and its tab is marked verified; the deliberate impostor on :4443
(valid Let's Encrypt certificate, unauthorised key) is replaced by the refusal page."""
import os, sys, time
from selenium import webdriver
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service

ADDON = os.environ.get('ADDON_DIR') or os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'browser', 'firefox'))
SITE = os.environ.get("SITE", "keywitness.clm.mt")
SHOTS = os.environ.get("SHOTS")

o = Options()
o.add_argument("-headless")
o.binary_location = os.environ.get("FIREFOX", "/mnt/data/tools/firefox/firefox")
d = webdriver.Firefox(options=o, service=Service(os.environ.get("GECKODRIVER", "/mnt/data/tools/geckodriver"),
                                              service_args=["--allow-system-access"]))  # read the toolbar button
results = []


def toolbar_title():
    """The add-on button's title for the selected tab, from Firefox's extension state (headless Firefox
    does not redraw toolbar widgets, so the DOM tooltip is stale)."""
    with d.context(d.CONTEXT_CHROME):
        return d.execute_script("""
          const {ExtensionParent} = ChromeUtils.importESModule("resource://gre/modules/ExtensionParent.sys.mjs");
          const ext = ExtensionParent.GlobalManager.getExtension("keywitness@clm.mt");
          const ba = ExtensionParent.apiManager.global.browserActionFor(ext);
          return ba.action.getProperty(gBrowser.selectedTab, "title");""")


try:
    d.install_addon(ADDON, temporary=os.environ.get("PERMANENT") != "1")  # noqa: deprecated alias, still supported
    time.sleep(2)
    d.get(f"https://{SITE}/")
    time.sleep(4)
    results.append(("real site loads", d.current_url.startswith(f"https://{SITE}/")))
    if SHOTS:
        d.save_screenshot(f"{SHOTS}/firefox-addon-real.png")
    t = toolbar_title()
    print("toolbar (real):", t)
    results.append(("real site marked verified by witness quorum", "verified" in t and "witnesses" in t))
    d.switch_to.new_window("tab")
    d.get(f"https://{SITE}:4443/")
    time.sleep(4)
    if SHOTS:
        d.save_screenshot(f"{SHOTS}/firefox-addon-impostor.png")
    print("toolbar (impostor):", toolbar_title())
    results.append(("impostor (valid CA cert, wrong key) refused", "refused.html" in d.current_url and "UnauthorisedKey" in d.current_url))
    d.get("https://example.com/")
    time.sleep(3)
    results.append(("other sites untouched", d.current_url.startswith("https://example.com/")))
finally:
    d.quit()
for name, ok in results:
    print(("PASS " if ok else "FAIL ") + name)
sys.exit(0 if len(results) == 4 and all(ok for _, ok in results) else 1)
