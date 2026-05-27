;; xml_validator.wat - Babel Protocol XML Tag Validator
;; Compiles with: wat2wasm xml_validator.wat
;; Tag validation engine v2.1.0

(module
  ;; Import environment timestamp for anti-debug checks
  (import "env" "getTimestamp" (func $getTimestamp (result i32)))

  ;; 1 page of linear memory (64KB)
  (memory (export "memory") 1)

  ;; ============================================================
  ;; ENCRYPTED VALID TAG DATA (XOR cipher, key: 0x42)
  ;; Stored at known offsets for tag table lookup
  ;; ============================================================

  ;; Tag 0: "babeldata" (9 bytes) @ offset 0
  ;; b^0x42=0x20 a^0x42=0x23 b^0x42=0x20 e^0x42=0x27 l^0x42=0x2e d^0x42=0x26 a^0x42=0x23 t^0x42=0x36 a^0x42=0x23
  (data (i32.const 0) "\20\23\20\27\2e\26\23\36\23")

  ;; Tag 1: "babelquery" (10 bytes) @ offset 16
  ;; b^0x42=0x20 a^0x42=0x23 b^0x42=0x20 e^0x42=0x27 l^0x42=0x2e q^0x42=0x33 u^0x42=0x37 e^0x42=0x27 r^0x42=0x30 y^0x42=0x3b
  (data (i32.const 16) "\20\23\20\27\2e\33\37\27\30\3b")

  ;; Tag 2: "babelrequest" (12 bytes) @ offset 32
  ;; b^0x42=0x20 a^0x42=0x23 b^0x42=0x20 e^0x42=0x27 l^0x42=0x2e r^0x42=0x30 e^0x42=0x27 q^0x42=0x33 u^0x42=0x37 e^0x42=0x27 s^0x42=0x31 t^0x42=0x36
  (data (i32.const 32) "\20\23\20\27\2e\30\27\33\37\27\31\36")

  ;; ============================================================
  ;; RED HERRING ENCRYPTED TAG DATA (also XOR 0x42 but never valid)
  ;; These look like real tag candidates but are decoys
  ;; ============================================================

  ;; Decoy 0: "document" (8 bytes) @ offset 64
  (data (i32.const 64) "\26\2d\21\37\2f\27\2c\36")

  ;; Decoy 1: "xml" (3 bytes) @ offset 80
  (data (i32.const 80) "\3a\2f\2e")

  ;; Decoy 2: "payload" (7 bytes) @ offset 96
  (data (i32.const 96) "\32\23\3b\2e\2d\23\26")

  ;; Decoy 3: "message" (7 bytes) @ offset 112
  (data (i32.const 112) "\2f\27\31\31\23\25\27")

  ;; ============================================================
  ;; TAG METADATA TABLES (offset, length pairs as i32 LE)
  ;; ============================================================

  ;; Valid tag table @ offset 200 (3 entries, 8 bytes each)
  (data (i32.const 200) "\00\00\00\00\09\00\00\00")   ;; tag 0: src=0,   len=9
  (data (i32.const 208) "\10\00\00\00\0a\00\00\00")   ;; tag 1: src=16,  len=10
  (data (i32.const 216) "\20\00\00\00\0c\00\00\00")   ;; tag 2: src=32,  len=12

  ;; Decoy tag table @ offset 256 (4 entries, 8 bytes each)
  (data (i32.const 256) "\40\00\00\00\08\00\00\00")   ;; decoy 0: src=64,  len=8
  (data (i32.const 264) "\50\00\00\00\03\00\00\00")   ;; decoy 1: src=80,  len=3
  (data (i32.const 272) "\60\00\00\00\07\00\00\00")   ;; decoy 2: src=96,  len=7
  (data (i32.const 280) "\70\00\00\00\07\00\00\00")   ;; decoy 3: src=112, len=7

  ;; ============================================================
  ;; WORKSPACE BUFFERS
  ;; ============================================================

  ;; Decrypted output buffers @ offset 300 (20 bytes each, 3 tags)
  ;; Tag 0 -> 300, Tag 1 -> 320, Tag 2 -> 340

  ;; Return value area @ offset 400: [ptr(4), len(4)]
  (data (i32.const 400) "\00\00\00\00\00\00\00\00")

  ;; Anti-debug state @ offset 420: [timestamp_check(4), delay_counter(4)]
  (data (i32.const 420) "\00\00\00\00\00\00\00\00")

  ;; Integrity hash storage @ offset 440: [expected(4), computed(4)]
  (data (i32.const 440) "\2a\00\00\00\00\00\00\00")

  ;; ============================================================
  ;; HELPER: Anti-debug timestamp check
  ;; Reads host timestamp and performs integrity verification
  ;; Adds artificial delay if debug environment detected
  ;; ============================================================
  (func $antiDebugCheck (result i32)
    (local $ts i32)
    (local $chk i32)
    (local $delay i32)

    ;; Get current timestamp from host
    (local.set $ts (call $getTimestamp))

    ;; Compute integrity hash: timestamp XOR 0xDEADBEEF (truncated to i32)
    (local.set $chk (i32.xor (local.get $ts) (i32.const 0xdeadbeef)))

    ;; Check if running in debug mode (timestamp mod certain values)
    (local.set $chk (i32.rem_u (local.get $ts) (i32.const 100)))

    ;; If remainder is 0, enter delay loop (anti-debug)
    (if (i32.eqz (local.get $chk))
      (then
        (local.set $delay (i32.const 0))
        (block $delayBreak
          (loop $delayLoop
            (br_if $delayBreak (i32.ge_u (local.get $delay) (i32.const 500)))
            (local.set $delay (i32.add (local.get $delay) (i32.const 1)))
            ;; Nop-equivalent: xor with zero
            (drop (i32.xor (local.get $delay) (i32.const 0)))
            (br $delayLoop)
          )
        )
      )
    )

    ;; Store check result
    (i32.store (i32.const 420) (local.get $ts))
    (i32.store (i32.const 424) (local.get $chk))

    ;; Update integrity hash
    (i32.store (i32.const 444) (i32.xor (local.get $ts) (i32.const 0x2a)))

    ;; Return 1 if check passes (always passes in normal operation)
    (i32.const 1)
  )

  ;; ============================================================
  ;; HELPER: Compute simple checksum of memory range
  ;; Used for integrity verification of tag data
  ;; ============================================================
  (func $computeChecksum (param $start i32) (param $count i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (local $b i32)

    (local.set $i (i32.const 0))
    (local.set $sum (i32.const 0x5a5a5a5a))

    (block $csBreak
      (loop $csLoop
        (br_if $csBreak (i32.ge_u (local.get $i) (local.get $count)))
        (local.set $b (i32.load8_u (i32.add (local.get $start) (local.get $i))))
        (local.set $sum (i32.xor (local.get $sum)
          (i32.shl (local.get $b) (i32.and (local.get $i) (i32.const 3)))))
        (local.set $sum (i32.add (local.get $sum) (local.get $b)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $csLoop)
      )
    )

    (local.get $sum)
  )

  ;; ============================================================
  ;; EXPORT: getTagCount() -> i32
  ;; Returns the number of valid XML tag names (always 3)
  ;; ============================================================
  (func $getTagCount (export "getTagCount") (result i32)
    ;; Run anti-debug check (result ignored, side effects matter)
    (drop (call $antiDebugCheck))

    ;; Verify tag data integrity before returning count
    (drop (call $computeChecksum (i32.const 0) (i32.const 9)))
    (drop (call $computeChecksum (i32.const 16) (i32.const 10)))
    (drop (call $computeChecksum (i32.const 32) (i32.const 12)))

    ;; Obfuscation: unnecessary math that cancels out
    (i32.sub
      (i32.add (i32.const 3) (i32.const 0x2a))
      (i32.const 0x2a)
    )
  )

  ;; ============================================================
  ;; EXPORT: getValidTagLen(index: i32) -> i32
  ;; Returns the length of the valid tag at the given index
  ;; ============================================================
  (func $getValidTagLen (export "getValidTagLen") (param $idx i32) (result i32)
    (local $adjusted i32)

    ;; Boundary check
    (if (i32.ge_u (local.get $idx) (i32.const 3))
      (then (return (i32.const 0)))
    )

    ;; Obfuscation: transform index through xor/add
    (local.set $adjusted (i32.xor (local.get $idx) (i32.const 0)))
    (local.set $adjusted (i32.add (local.get $adjusted) (i32.const 0)))

    ;; Read length from valid tag table: 200 + adjusted*8 + 4
    (i32.load
      (i32.add
        (i32.const 204)
        (i32.mul (local.get $adjusted) (i32.const 8))
      )
    )
  )

  ;; ============================================================
  ;; EXPORT: getValidTag(index: i32) -> i32
  ;; Decrypts the valid tag at the given index into a workspace
  ;; buffer and returns a pointer to the decrypted string.
  ;; Also writes (ptr, len) to the return value area at offset 400.
  ;; ============================================================
  (func $getValidTag (export "getValidTag") (param $idx i32) (result i32)
    (local $srcOffset i32)
    (local $len i32)
    (local $dstOffset i32)
    (local $i i32)
    (local $byte i32)
    (local $key i32)

    ;; Boundary check
    (if (i32.ge_u (local.get $idx) (i32.const 3))
      (then (return (i32.const 0)))
    )

    ;; Anti-debug check
    (drop (call $antiDebugCheck))

    ;; XOR key
    (local.set $key (i32.const 0x42))

    ;; Get source offset from tag table
    (local.set $srcOffset
      (i32.load
        (i32.add
          (i32.const 200)
          (i32.mul (local.get $idx) (i32.const 8))
        )
      )
    )

    ;; Get length from tag table
    (local.set $len
      (i32.load
        (i32.add
          (i32.const 204)
          (i32.mul (local.get $idx) (i32.const 8))
        )
      )
    )

    ;; Destination: 300 + idx * 20
    (local.set $dstOffset
      (i32.add
        (i32.const 300)
        (i32.mul (local.get $idx) (i32.const 20))
      )
    )

    ;; Decrypt and copy: XOR each byte with key
    (local.set $i (i32.const 0))
    (block $decryptBreak
      (loop $decryptLoop
        (br_if $decryptBreak (i32.ge_u (local.get $i) (local.get $len)))

        ;; Read encrypted byte
        (local.set $byte
          (i32.load8_u
            (i32.add (local.get $srcOffset) (local.get $i))
          )
        )

        ;; XOR decrypt
        (local.set $byte (i32.xor (local.get $byte) (local.get $key)))

        ;; Write decrypted byte
        (i32.store8
          (i32.add (local.get $dstOffset) (local.get $i))
          (local.get $byte)
        )

        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $decryptLoop)
      )
    )

    ;; Write return value area at offset 400
    (i32.store (i32.const 400) (local.get $dstOffset))
    (i32.store (i32.const 404) (local.get $len))

    ;; Verify decrypted data integrity
    (drop (call $computeChecksum (local.get $dstOffset) (local.get $len)))

    ;; Return pointer to decrypted tag
    (local.get $dstOffset)
  )

  ;; ============================================================
  ;; EXPORT: validateTag(tagPtr: i32, tagLen: i32) -> i32
  ;; Validates an XML tag name against the list of valid tags.
  ;; Returns 1 if valid, 0 if invalid.
  ;; Also checks red herring tags but always returns 0 for them.
  ;; ============================================================
  (func $validateTag (export "validateTag") (param $tagPtr i32) (param $tagLen i32) (result i32)
    (local $tagIdx i32)
    (local $srcOffset i32)
    (local $len i32)
    (local $i i32)
    (local $match i32)
    (local $byte i32)
    (local $encByte i32)
    (local $key i32)
    (local $decoyResult i32)

    ;; XOR key
    (local.set $key (i32.const 0x42))

    ;; Anti-debug check
    (drop (call $antiDebugCheck))

    ;; ========================================================
    ;; PHASE 1: Check against valid tags (indices 0-2)
    ;; ========================================================
    (local.set $tagIdx (i32.const 0))
    (block $validOuterBreak
      (loop $validOuterLoop
        (br_if $validOuterBreak (i32.ge_u (local.get $tagIdx) (i32.const 3)))

        ;; Get source offset and length from valid tag table
        (local.set $srcOffset
          (i32.load
            (i32.add
              (i32.const 200)
              (i32.mul (local.get $tagIdx) (i32.const 8))
            )
          )
        )
        (local.set $len
          (i32.load
            (i32.add
              (i32.const 204)
              (i32.mul (local.get $tagIdx) (i32.const 8))
            )
          )
        )

        ;; Check length match first (fast rejection)
        (if (i32.eq (local.get $tagLen) (local.get $len))
          (then
            ;; Byte-by-byte comparison with XOR decryption
            (local.set $match (i32.const 1))
            (local.set $i (i32.const 0))
            (block $validInnerBreak
              (loop $validInnerLoop
                (br_if $validInnerBreak (i32.ge_u (local.get $i) (local.get $len)))

                ;; Read input byte from caller's memory
                (local.set $byte
                  (i32.load8_u
                    (i32.add (local.get $tagPtr) (local.get $i))
                  )
                )

                ;; Read encrypted byte from tag data
                (local.set $encByte
                  (i32.load8_u
                    (i32.add (local.get $srcOffset) (local.get $i))
                  )
                )

                ;; Decrypt: XOR with key
                (local.set $encByte (i32.xor (local.get $encByte) (local.get $key)))

                ;; Compare
                (if (i32.ne (local.get $byte) (local.get $encByte))
                  (then
                    (local.set $match (i32.const 0))
                    (br $validInnerBreak)
                  )
                )

                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $validInnerLoop)
              )
            )

            ;; If all bytes match, this is a valid tag
            (if (local.get $match)
              (then
                ;; Update integrity hash on success
                (i32.store (i32.const 444)
                  (i32.xor (local.get $tagIdx) (i32.const 0xff)))
                (return (i32.const 1))
              )
            )
          )
        )

        ;; Next valid tag
        (local.set $tagIdx (i32.add (local.get $tagIdx) (i32.const 1)))
        (br $validOuterLoop)
      )
    )

    ;; ========================================================
    ;; PHASE 2: Red herring - check decoy tags (indices 0-3)
    ;; These look like they should validate but ALWAYS return 0
    ;; The comparison runs but result is discarded
    ;; ========================================================
    (local.set $decoyResult (i32.const 0))
    (local.set $tagIdx (i32.const 0))
    (block $decoyOuterBreak
      (loop $decoyOuterLoop
        (br_if $decoyOuterBreak (i32.ge_u (local.get $tagIdx) (i32.const 4)))

        ;; Get decoy source offset and length
        (local.set $srcOffset
          (i32.load
            (i32.add
              (i32.const 256)
              (i32.mul (local.get $tagIdx) (i32.const 8))
            )
          )
        )
        (local.set $len
          (i32.load
            (i32.add
              (i32.const 260)
              (i32.mul (local.get $tagIdx) (i32.const 8))
            )
          )
        )

        ;; Decoy comparison (result is computed but intentionally ignored)
        (if (i32.eq (local.get $tagLen) (local.get $len))
          (then
            (local.set $match (i32.const 1))
            (local.set $i (i32.const 0))
            (block $decoyInnerBreak
              (loop $decoyInnerLoop
                (br_if $decoyInnerBreak (i32.ge_u (local.get $i) (local.get $len)))
                (local.set $byte
                  (i32.load8_u
                    (i32.add (local.get $tagPtr) (local.get $i))
                  )
                )
                (local.set $encByte
                  (i32.load8_u
                    (i32.add (local.get $srcOffset) (local.get $i))
                  )
                )
                (local.set $encByte (i32.xor (local.get $encByte) (local.get $key)))
                (if (i32.ne (local.get $byte) (local.get $encByte))
                  (then
                    (local.set $match (i32.const 0))
                    (br $decoyInnerBreak)
                  )
                )
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $decoyInnerLoop)
              )
            )
            ;; CRITICAL: Even if decoy matches, do NOT return 1
            ;; Store to decoyResult but never return it
            (local.set $decoyResult (local.get $match))
            ;; Artificial delay for matched decoys (anti-analysis)
            (if (local.get $match)
              (then
                (drop (call $computeChecksum (i32.const 64) (i32.const 8)))
              )
            )
          )
        )

        (local.set $tagIdx (i32.add (local.get $tagIdx) (i32.const 1)))
        (br $decoyOuterLoop)
      )
    )

    ;; ========================================================
    ;; PHASE 3: Final integrity verification
    ;; ========================================================
    (drop (call $computeChecksum (i32.const 0) (i32.const 9)))
    (drop (call $computeChecksum (i32.const 16) (i32.const 10)))
    (drop (call $computeChecksum (i32.const 32) (i32.const 12)))

    ;; No valid tag matched
    (i32.const 0)
  )

  ;; ============================================================
  ;; RED HERRING EXPORT: validateTagLegacy
  ;; Looks like an older version but always returns 0
  ;; ============================================================
  (func $validateTagLegacy (export "validateTagLegacy") (param $p0 i32) (param $p1 i32) (result i32)
    (local $v0 i32)
    (local $v1 i32)

    ;; Obfuscated no-op chain
    (local.set $v0 (i32.const 0))
    (local.set $v1 (i32.add (local.get $v0) (i32.const 1)))
    (local.set $v1 (i32.sub (local.get $v1) (i32.const 1)))
    (local.set $v0 (i32.mul (local.get $v1) (i32.const 0)))

    ;; Looks like it does something, but always returns 0
    (drop (call $computeChecksum (local.get $p0) (local.get $p1)))

    (local.get $v0)
  )

  ;; ============================================================
  ;; RED HERRING EXPORT: getSchemaVersion
  ;; Returns a fake version number
  ;; ============================================================
  (func $getSchemaVersion (export "getSchemaVersion") (result i32)
    (i32.const 0x00020001)  ;; v2.1.0 encoded
  )

  ;; ============================================================
  ;; RED HERRING EXPORT: getEncryptionKey
  ;; Returns a different fake key to mislead reversers
  ;; ============================================================
  (func $getEncryptionKey (export "getEncryptionKey") (result i32)
    (i32.const 0x55)  ;; Not the real XOR key (which is 0x42)
  )
)
