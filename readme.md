# PoC: OOB read/write in Open-SAE-J1939 Read_Response_Request_Software_Identification

DanielMartensson/Open-SAE-J1939 @ HEAD b3516fc (2026-11-10, actively maintained).
File: Src/SAE_J1939/SAE_J1939-71_Application_Layer/Request_Software_Identification.c:69-70.
Classes: CWE-125 stack out-of-bounds READ (confirmed, ASan) + CWE-787 OOB WRITE
past identifications[MAX_IDENTIFICATION=30] (intra-struct, data[0] > 30).

## Build & run (full source tree + hardware stubs in the PoC)
INCS = every Src subdir except Examples/Documentation (-I each)
SRCS = every Src/*.c except Main.c, Hardware/*.c, Examples, Documentation,
       Startup_ECU.c, Closedown_ECU.c
```
clang -g -fsanitize=address $INCS poc_software_identification_oob.c $SRCS -o p && ./p
=> AddressSanitizer: stack-buffer-overflow READ in
   SAE_J1939_Read_Response_Request_Software_Identification Request_Software_Identification.c:70
   ('data' [48,56), access at offset 56)
```

## Root cause
```c
void SAE_J1939_Read_Response_Request_Software_Identification(J1939 *j1939, uint8_t SA, uint8_t data[]) {
    j1939->from_other_ecu_identifications.software_identification.number_of_fields = data[0];
    ...
    for(i = 0; i < data[0]; i++){                                    /* data[0] attacker-controlled, 0..255 */
        j1939->..software_identification.identifications[i] = data[i+1];   /* line 70 */
    }
}
```
`data` is the raw 8-byte CAN frame (from Open_SAE_J1939_Listen_For_Messages).
`data[0]` is used, unbounded, as the field count:
- READ: `data[i+1]` for i up to data[0]-1 → reads up to data[255], i.e. up to
  247 bytes past the 8-byte frame (adjacent stack). CWE-125.
- WRITE: `identifications[i]`, array size MAX_IDENTIFICATION = 30, so data[0] > 30
  writes past the array into adjacent J1939 struct fields. CWE-787.

## Reachability (one crafted CAN frame, default build)
`Open_SAE_J1939_Listen_For_Messages()` routes a frame with id0=0x18, id1=0xFE,
DA=0xDA (PGN 0x18FEDA / 65242, "Software Identification") to this handler with
the raw 8-byte frame. An attacker on the J1939/CAN bus sends one such frame with
data[0] > 7 (read) / > 30 (write). No authentication; the trigger byte is fully
attacker-controlled. The leaked stack bytes land in `identifications[]`, which a
peer can later read back (information disclosure), and the struct write corrupts
other J1939 state.

## Why novel (dedup)
Distinct from the three disclosed Open-SAE-J1939 CVEs — CVE-2026-37534 and
CVE-2026-37537 (Transport Protocol integer underflows) and CVE-2026-42467
(SAE_J1939_Read_Binary_Data_Transfer_DM16 DoS). The Nov-2026 CertiK fix (PR #93)
capped Transport Protocol + ECU/Component identification only; Software
Identification was not touched (git log confirms). No matching repo issue/PR.
It is the same single-frame "data[0] as unbounded count" pattern as the DM16 CVE,
in a different, still-vulnerable function (CVEs are assigned per function/location
— cf. OVMS3's three separate log-parser CVEs).

## Fix (mirror the DM16 / ECU-ID cap)
```c
uint8_t n = data[0];
if (n > 7) n = 7;                       /* single frame carries at most 7 payload bytes */
if (n > MAX_IDENTIFICATION) n = MAX_IDENTIFICATION;
for (i = 0; i < n; i++)
    ...identifications[i] = data[i+1];
```
