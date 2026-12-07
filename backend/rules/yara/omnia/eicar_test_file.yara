// Omnia's own rule (same licence as Omnia): the EICAR anti-malware test file, a harmless
// 68-byte text every antivirus engine detects on purpose. It lets an operator check that the
// malware engine works without handling real malware.

rule Omnia_EICAR_Test_File
{
    meta:
        author      = "Omnia"
        description = "EICAR anti-malware test file (harmless, used to verify the engine)"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar at 0 and filesize < 256
}
