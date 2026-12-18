import httpx

REPO = "criminalip/C2-Daily-Feed"
API_URL = f"https://api.github.com/repos/{REPO}/contents"

with httpx.Client(timeout=20.0) as client:
    # 1. Ask GitHub what files/folders r inside the repo
    res = client.get(API_URL, headers={"Accept": "application/vnd.github+json"})
    res.raise_for_status()
    entries = res.json()

    print("=== Files & Folders in Repo ===")
    for item in entries:
        print(f"  [{item['type']}] {item['name']} -> {item.get('download_url')}")

    # 2. Download the first .txt or .csv file we find and print its first 10 lines
    feed_files = [e for e in entries if e["type"] == "file" and e["name"].endswith((".txt", ".csv"))]
    if feed_files:
        latest = feed_files[-1]
        print(f"\n=== First 10 lines of {latest['name']} ===")
        raw = client.get(latest["download_url"])
        raw.raise_for_status()
        for line in raw.text.splitlines()[:10]:
            print("  ", repr(line))
    else:
        print("\nNo .txt/.csv files in the root folder — likely inside a subfolder.")
