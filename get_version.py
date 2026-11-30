import re
with open("diagnostic.py", encoding="utf-8") as f:
    print(re.search(r'APP_VERSION\s*=\s*"([^"]+)"', f.read()).group(1))