# MetaScan

**MetaScan** is a console file and folder scanner for Windows that shows
more than Explorer does.

## Features

- File info: name, type, size, created / modified / accessed dates
- Human-readable size (KB / MB / GB)
- SHA-256 hash of the file, with a progress bar for large files
- For exe/dll: bitness (32/64), compile date, PE sections,
  publisher, version, copyright
- Digital signature check (via PowerShell)
- Icon extraction from exe to PNG
- Folder analysis: file count, total size, top-5 extensions,
  subfolder tree with sizes
- Export of the full scan report to .txt

## MetaScan vs Explorer

| Info                  | Explorer | MetaScan |
|-----------------------|----------|----------|
| Size                  | yes      | yes      |
| Dates down to seconds | no       | yes      |
| SHA-256 hash          | no       | yes      |
| exe bitness           | no       | yes      |
| exe compile date      | no       | yes      |
| Signature & publisher | partial  | yes      |
| Folder extension top  | no       | yes      |

## Requirements

- Windows
- Python 3.10+

## Installation

Run in the terminal:

```
py -m pip install -r requirements.txt
```

## Usage

Run `metascan.py`, type a file or folder path - the program does the rest.

## License

MIT
