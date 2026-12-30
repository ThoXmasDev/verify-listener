import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verification_code_listener as listener


class VerificationExtractionTests(unittest.TestCase):
    def test_simplified_and_traditional_chinese(self):
        self.assertEqual(listener.extract_verification_code("验证码：123456")[0], "123456")
        self.assertEqual(listener.extract_verification_code("驗 證 碼：123457")[0], "123457")
        self.assertEqual(listener.extract_verification_code("登入驗證碼是：A1B2C3")[0], "A1B2C3")

    def test_common_english_forms(self):
        self.assertEqual(listener.extract_verification_code("Your verification code is 123458")[0], "123458")
        self.assertEqual(listener.extract_verification_code("Your code is 123459")[0], "123459")
        self.assertEqual(listener.extract_verification_code("OTP: 123460")[0], "123460")
        self.assertEqual(listener.extract_verification_code("PIN: 123461")[0], "123461")
        self.assertEqual(listener.extract_verification_code("verification code: AB12-CD34")[0], "AB12-CD34")

    def test_code_before_service_name(self):
        self.assertEqual(listener.extract_verification_code("139992 is your Instagram code")[0], "139992")
        self.assertEqual(listener.extract_verification_code("83342 是你的 Facebook 验证码")[0], "83342")
        self.assertEqual(listener.extract_verification_code("验证码：0000")[0], "0000")

    def test_transport_noise_is_not_a_code(self):
        self.assertIsNone(listener.extract_verification_code("SIM1_中国联通_+8613812345678")[0])

    def test_truncated_xml_falls_back_to_visible_text(self):
        payload = "<toast><visual><binding><text>验证码：123461"
        self.assertEqual(listener.extract_toast_text(payload), "验证码：123461")

    def test_qq_mail_markers_include_traditional_and_english(self):
        config = listener._default_config()
        self.assertTrue(listener.is_app_allowed("QQ", "新郵件來自 Example", config))
        self.assertTrue(listener.is_app_allowed("QQ", "New email from Example", config))
        self.assertFalse(listener.is_app_allowed("QQ", "普通聊天消息", config))


if __name__ == "__main__":
    unittest.main()
