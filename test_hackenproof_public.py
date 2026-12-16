import requests
from bs4 import BeautifulSoup

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
}

def test_list_page():
    r = requests.get("https://dashboard.hackenproof.com/public-bug-bounty-list", headers=HEADERS, timeout=15)
    print("LIST PAGE status:", r.status_code)
    print("First 500 chars:", r.text[:500])
    if "Just a moment" in r.text or "cf-browser-verification" in r.text:
        print("!!! CLOUDFLARE BLOCK DETECTED on list page")

def test_program_page():
    r = requests.get("https://hackenproof.com/programs/pionex-app-and-api", headers=HEADERS, timeout=15)
    print("\nPROGRAM PAGE status:", r.status_code)
    print("First 500 chars:", r.text[:500])
    if "Just a moment" in r.text or "cf-browser-verification" in r.text:
        print("!!! CLOUDFLARE BLOCK DETECTED on program page")
    else:
        soup = BeautifulSoup(r.text, "html.parser")
        print("Title:", soup.title.string if soup.title else "NO TITLE")

test_list_page()
test_program_page()
