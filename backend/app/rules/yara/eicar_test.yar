rule EICAR_Test_File
{
    meta:
        description = "Detects the standard EICAR antivirus test string"
        author = "mayur.sus SOC Lab"
        severity = "critical"

    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $eicar
}