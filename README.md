# CBC-MAC Forgery in Python
![Course: Intro to Cryptography](https://img.shields.io/badge/Course-Intro%20to%20Cryptography-gold?style=flat-square) ![Python Version](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fwdiz25%2Fcbc_mac%2Fmain%2Fpyproject.toml&style=flat-square)

CBC-MAC is a cryptographic technique to produce an authentication tag verifying message integrity and authenticity. Its main weakness is that it is only secure for fixed-length messages. This project creates a basic implementation in Python using AES and demonstrates how a tag can be forged for variable-length messages. CBC-MAC should not be used outside of educational purposes. CMAC and HMAC are secure alternatives. Check out the [analysis](ANALYSIS.md) for more details and to see the demo.

## How to Run

### Option A: uv (recommended)
uv installs the correct Python version and all dependencies automatically.
```
uv sync
uv run main.py
uv run pytest
```

### Option B: pip
The following instructions were tested on Kent State library computers and may not work for all devices. Using uv is the recommended method for running this program.

```
py install 3.14
py -3.14 -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install pytest pycryptodome
python main.py
py -m pytest
```