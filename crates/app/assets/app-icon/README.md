# SockWorker app icon

The SockWorker app icon, made by DHPLab Consulting: a green ring crossed by a two-lane arrow.

- Original shapes drawn by hand: no fonts or outside artwork, and no third-party licence. The source note is `SOURCE.md`.
- The files are kept exactly as delivered. They are not redrawn or converted.
  - `sockworker-icon.svg`: the master drawing (1024×1024)
  - `sockworker-icon-small.svg`: a simplified drawing for 16 and 24 px
  - PNG 16 and 24: made from the small drawing. The other PNGs (32, 48, 64, 128, 256, 512): made from the master
  - `icon.ico`: 16, 24, 32, 48 and 64 as 32-bit BMP, 256 as PNG (the same bytes as `sockworker-icon-256.png`)
- Used by: the window icon (`sockworker-icon-256.png`, `src/infra/app_icon.rs`), the exe resources and the installer (`icon.ico`), and the Linux packages (the PNGs)

## SHA-256

The test `app_icon_files_match_the_readme_hashes` (`src/infra/app_icon.rs`) checks every file against these values.

```
11a532af6ca53b753577972010ac00583be90e160853efec737ee2f4d3b7c644  icon.ico
8133659341835596639cc58a4bf6566d7e7cb6a2df851dd7549b3c9aaf43cb1d  sockworker-icon.svg
915d216ad9e92ba4161e624316c426338726eb3be97e1caa4c2c788eba53d27c  sockworker-icon-small.svg
2d2c8d6c0d002bedb024bf765933fafcdc212257aaf9b2a45077d404928e72ed  sockworker-icon-16.png
b5fc43fd792a18d14468db3dd74e7c1271e24f03ffc2ca78de1c5f988e14b144  sockworker-icon-24.png
014a02203b36ce84627c4226271de437bf498263c9812ee7cb848c9b652b9d3e  sockworker-icon-32.png
cfac17310de93956fdd3bedd002693915f0c472eb8981fcdd555e38f430230cc  sockworker-icon-48.png
5288d06ae817aa746215581fedbc9c051a71e191bac069cbe1a353ce424046f0  sockworker-icon-64.png
c24194ed374320379eed9ce99a07b83962ddd360c8b6065383b2fea08cf2bafb  sockworker-icon-128.png
b84981a066fe139bad3dc5a9a877725f939f8ce5c1cacc9a840df58498f5bbef  sockworker-icon-256.png
65f8995bd451e46d555c6760a66f93cd0fb91de299cba14a97d7a41d7ca0b51d  sockworker-icon-512.png
fee1ec9cfd34315afae64c3605b06c07ca247ab9d4079c90f9c9a5ffd7001d83  SOURCE.md
```

The SVGs and `SOURCE.md` have LF line endings. This folder is `-text` in `.gitattributes`, so a Windows checkout with `core.autocrlf=true` does not turn them into CRLF and change their hashes.
