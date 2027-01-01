"""Install the actual built packages in disposable browser profiles."""
import hashlib,json,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def chromium():
    from playwright.sync_api import sync_playwright
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp); addon=base/"addon"; addon.mkdir()
        with zipfile.ZipFile(ROOT/"dist/WSI-SecLens-chromium-0.6.0.zip") as z:z.extractall(addon)
        # Chromium's unpacked-extension identifier is derived from the absolute path.
        digest=hashlib.sha256(str(addon.resolve()).encode()).hexdigest()[:32]
        extension_id="".join(chr(ord("a")+int(ch,16)) for ch in digest)
        with sync_playwright() as p:
            ctx=p.chromium.launch_persistent_context(str(base/"profile"),channel="chromium",headless=True,args=["--disable-extensions-except="+str(addon),"--load-extension="+str(addon)])
            try:
                page=ctx.new_page()
                page.goto("chrome-extension://"+extension_id+"/popup.html")
                page.locator("#input").fill("test"); page.locator("#operation").select_option("hash");page.locator("#run").click()
                page.wait_for_function("document.querySelector('#result').textContent.length===64")
                assert page.locator("#result").text_content()==hashlib.sha256(b"test").hexdigest()
                page.locator("#clear").click();assert page.locator("#input").input_value()==""
                print("Chromium: unpacked extension loaded, popup hash verified and clear passed.")
            finally:ctx.close()

def firefox():
    from selenium import webdriver
    from selenium.webdriver.firefox.options import Options
    options=Options();options.add_argument("-headless")
    driver=webdriver.Firefox(options=options)
    try:
        identifier=driver.install_addon(str(ROOT/"dist/WSI-SecLens-firefox-0.6.0.zip"),temporary=True)
        assert identifier=="seclens@websecurityinsights.my.id",identifier
        driver.uninstall_addon(identifier)
        print("Firefox: temporary add-on installed, expected ID verified, uninstalled.")
    finally:driver.quit()

if __name__=="__main__":
    subprocess.run([sys.executable,str(ROOT/"scripts/build_extensions.py")],check=True)
    if len(sys.argv)!=2 or sys.argv[1] not in ("chromium","firefox"):raise SystemExit("choose chromium or firefox")
    globals()[sys.argv[1]]()
