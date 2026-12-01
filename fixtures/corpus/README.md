# Real-Build Corpus (`fixtures/corpus/`)

## Android Corpus (`MANIFEST.json`)
- 27 redistributable open-source F-Droid APKs (5 Flutter, 3 React Native, 5 `> 80 MiB`, 14 other native/mixed APKs).
- Third-party binaries are **not** committed; they are downloaded on demand to `$TEMP/appready-corpus` and verified by SHA-256 against `MANIFEST.json`.
- AABs: 0 real FOSS AABs obtained (F-Droid distributes APKs only; checked 12 FOSS GitHub repos and none published `.aab` release assets).

## iOS Real-IPA Corpus (`fixtures/corpus/ios/`) — `NOT RUN`
No macOS / Xcode toolchain is available in this environment, so **no real Xcode-built IPA has been tested**.

### iOS Rules Never Run on a Real Binary
- Active (tested only on synthetic minimal IPA fixtures in `fixtures/rules/`):
  `RULE-IOS-001`, `RULE-IOS-002`, `RULE-IOS-003`, `RULE-IOS-005`, `RULE-IOS-006`,
  `RULE-IOS-007`, `RULE-IOS-008`, `RULE-IOS-010`, `RULE-IOS-011`, `RULE-IOS-012`, `RULE-IOS-013`
- `DRAFT_BLOCKED` (`[VERIFY]`): `RULE-IOS-004`, `RULE-IOS-009`

### Human Procedure to Supply Xcode-Built IPAs
1. On macOS with Xcode installed, archive an open-source iOS app (`Product -> Archive` or `xcodebuild archive -scheme <Scheme> -archivePath build/App.xcarchive`).
2. Export an **ad-hoc** or **development** `.ipa` (unencrypted by FairPlay):
   ```bash
   xcodebuild -exportArchive -archivePath build/App.xcarchive \
     -exportPath build/ipa -exportOptionsPlist ExportOptions.plist
   ```
3. Copy the resulting `.ipa` file(s) into `fixtures/corpus/ios/` (do not commit proprietary or App Store-encrypted binaries).
4. Run the automatic corpus test:
   ```bash
   pytest tests/corpus/test_real_ipa_corpus.py -v
   ```
