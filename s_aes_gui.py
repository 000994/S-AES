"""
美化版S-AES图形界面
采用现代化设计，改善用户体验
"""
import sys
import random
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                             QLabel, QLineEdit, QPushButton, QTextEdit, QComboBox, QSpinBox,
                             QMessageBox, QGroupBox, QFrame, QProgressBar, QTabWidget)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QPalette, QColor
from s_aes_core import SAES


class StyledButton(QPushButton):
    """自定义样式按钮"""

    def __init__(self, text, parent=None):
        super().__init__(text, parent)
        self.setMinimumHeight(35)
        self.setFont(QFont("Arial", 10))


class MITMWorker(QThread):
    """中间相遇攻击工作线程"""
    finished = pyqtSignal(object)
    progress = pyqtSignal(int)

    def __init__(self, pairs):
        super().__init__()
        self.pairs = pairs

    def run(self):
        try:
            key = SAES.meet_in_the_middle(self.pairs)
            self.finished.emit(key)
        except Exception as e:
            self.finished.emit(str(e))


class SAESGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        # 存储CBC加密结果的变量
        self.stored_cipher = b''
        self.stored_iv = 0
        self.mitm_worker = None
        self.setWindowTitle("🔐 S-AES加密解密工具 - 专业版")
        self.setGeometry(100, 100, 900, 700)
        self.setStyleSheet("""
            QMainWindow {
                background-color: #f0f2f5;
            }
            QGroupBox {
                font-weight: bold;
                border: 2px solid #dcdfe6;
                border-radius: 8px;
                margin-top: 1ex;
                padding-top: 10px;
                background-color: white;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
                color: #409eff;
            }
            QPushButton {
                background-color: #409eff;
                border: none;
                border-radius: 6px;
                color: white;
                padding: 8px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #66b1ff;
            }
            QPushButton:pressed {
                background-color: #3a8ee6;
            }
            QLineEdit, QTextEdit {
                border: 2px solid #dcdfe6;
                border-radius: 6px;
                padding: 8px;
                font-size: 14px;
            }
            QLineEdit:focus, QTextEdit:focus {
                border-color: #409eff;
            }
            QComboBox {
                border: 2px solid #dcdfe6;
                border-radius: 6px;
                padding: 8px;
                background-color: white;
            }
        """)
        self.setWindowTitle("🔐 S-AES加密解密工具 - 专业版")
        self.init_ui()

    def init_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setSpacing(15)
        main_layout.setContentsMargins(20, 20, 20, 20)

        # 标题
        title_label = QLabel("🔐 S-AES加密解密工具")
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setFont(QFont("Arial", 16, QFont.Bold))
        title_label.setStyleSheet("color: #303133; margin-bottom: 10px;")
        main_layout.addWidget(title_label)

        # 功能选择标签页
        self.tab_widget = QTabWidget()
        self.tab_widget.setFont(QFont("Arial", 10))

        # 创建各个功能标签页
        self.basic_tab = self._create_basic_tab()
        self.ascii_tab = self._create_ascii_tab()
        self.double_tab = self._create_double_tab()
        self.triple_tab = self._create_triple_tab()
        self.mitm_tab = self._create_mitm_tab()
        self.cbc_tab = self._create_cbc_tab()

        self.tab_widget.addTab(self.basic_tab, "🔧 基础加解密")
        self.tab_widget.addTab(self.ascii_tab, "📝 ASCII加解密")
        self.tab_widget.addTab(self.double_tab, "🔑 双重加解密")
        self.tab_widget.addTab(self.triple_tab, "🔐 三重加解密")
        self.tab_widget.addTab(self.mitm_tab, "🎯 中间相遇攻击")
        self.tab_widget.addTab(self.cbc_tab, "🔗 CBC模式")

        main_layout.addWidget(self.tab_widget)

        # 结果显示区
        result_group = QGroupBox("📊 执行结果")
        result_layout = QVBoxLayout(result_group)
        self.result_text = QTextEdit()
        self.result_text.setReadOnly(True)
        self.result_text.setFont(QFont("Consolas", 10))
        self.result_text.setStyleSheet("background-color: #fafafa;")
        result_layout.addWidget(self.result_text)
        main_layout.addWidget(result_group)

    def _create_input_field(self, label_text, placeholder="", is_textarea=False):
        """创建统一的输入字段"""
        layout = QHBoxLayout()
        label = QLabel(label_text)
        label.setMinimumWidth(120)
        layout.addWidget(label)

        if is_textarea:
            input_field = QTextEdit()
            input_field.setMaximumHeight(80)
        else:
            input_field = QLineEdit()
        input_field.setPlaceholderText(placeholder)
        layout.addWidget(input_field)

        return layout, input_field

    def _create_basic_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        # 输入区
        input_group = QGroupBox("输入参数")
        input_layout = QVBoxLayout(input_group)

        plain_layout, self.basic_plain = self._create_input_field(
            "16位明文：", "十六进制，如：1234")
        input_layout.addLayout(plain_layout)

        key_layout, self.basic_key = self._create_input_field(
            "16位密钥：", "十六进制，如：ABCD")
        input_layout.addLayout(key_layout)

        layout.addWidget(input_group)

        # 按钮区
        btn_layout = QHBoxLayout()
        encrypt_btn = StyledButton("🔒 加密")
        encrypt_btn.clicked.connect(self.basic_encrypt)
        decrypt_btn = StyledButton("🔓 解密")
        decrypt_btn.clicked.connect(self.basic_decrypt)
        btn_layout.addWidget(encrypt_btn)
        btn_layout.addWidget(decrypt_btn)
        layout.addLayout(btn_layout)

        layout.addStretch()
        return widget

    def _create_ascii_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        input_group = QGroupBox("输入参数")
        input_layout = QVBoxLayout(input_group)

        layout.addWidget(QLabel("ASCII字符串："))
        self.ascii_text = QTextEdit()
        self.ascii_text.setPlaceholderText("输入要加密/解密的字符串")
        self.ascii_text.setMaximumHeight(80)
        input_layout.addWidget(self.ascii_text)

        key_layout, self.ascii_key = self._create_input_field(
            "16位密钥：", "十六进制，如：1A2B")
        input_layout.addLayout(key_layout)

        layout.addWidget(input_group)

        btn_layout = QHBoxLayout()
        encrypt_btn = StyledButton("🔒 ASCII加密")
        encrypt_btn.clicked.connect(self.ascii_encrypt)
        decrypt_btn = StyledButton("🔓 ASCII解密")
        decrypt_btn.clicked.connect(self.ascii_decrypt)
        btn_layout.addWidget(encrypt_btn)
        btn_layout.addWidget(decrypt_btn)
        layout.addLayout(btn_layout)

        layout.addStretch()
        return widget

    def _create_double_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        input_group = QGroupBox("输入参数")
        input_layout = QVBoxLayout(input_group)

        plain_layout, self.double_plain = self._create_input_field(
            "16位明文：", "十六进制，如：3456")
        input_layout.addLayout(plain_layout)

        key_layout, self.double_key = self._create_input_field(
            "32位密钥：", "十六进制，如：1234ABCD")
        input_layout.addLayout(key_layout)

        layout.addWidget(input_group)

        btn_layout = QHBoxLayout()
        encrypt_btn = StyledButton("🔒 双重加密")
        encrypt_btn.clicked.connect(self.double_encrypt)
        decrypt_btn = StyledButton("🔓 双重解密")
        decrypt_btn.clicked.connect(self.double_decrypt)
        btn_layout.addWidget(encrypt_btn)
        btn_layout.addWidget(decrypt_btn)
        layout.addLayout(btn_layout)

        layout.addStretch()
        return widget

    def _create_triple_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        input_group = QGroupBox("输入参数")
        input_layout = QVBoxLayout(input_group)

        mode_layout = QHBoxLayout()
        mode_layout.addWidget(QLabel("加密模式："))
        self.triple_mode = QComboBox()
        self.triple_mode.addItems(["32位密钥（K1+K2）", "48位密钥（K1+K2+K3）"])
        mode_layout.addWidget(self.triple_mode)
        input_layout.addLayout(mode_layout)

        plain_layout, self.triple_plain = self._create_input_field(
            "16位明文：", "十六进制，如：5678")
        input_layout.addLayout(plain_layout)

        self.triple_key_layout, self.triple_key = self._create_input_field(
            "32位密钥：", "十六进制，如：ABCD1234")
        input_layout.addLayout(self.triple_key_layout)

        layout.addWidget(input_group)

        btn_layout = QHBoxLayout()
        encrypt_btn = StyledButton("🔒 三重加密")
        encrypt_btn.clicked.connect(self.triple_encrypt)
        decrypt_btn = StyledButton("🔓 三重解密")
        decrypt_btn.clicked.connect(self.triple_decrypt)
        btn_layout.addWidget(encrypt_btn)
        btn_layout.addWidget(decrypt_btn)
        layout.addLayout(btn_layout)

        layout.addStretch()
        return widget

    def _create_mitm_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        input_group = QGroupBox("攻击参数")
        input_layout = QVBoxLayout(input_group)

        input_layout.addWidget(QLabel("明密文对（每行格式：明文,密文）："))
        self.mitm_pairs = QTextEdit()
        self.mitm_pairs.setPlaceholderText("例如：1234,5678\nABCD,EF01\n（至少需要1对，建议2对以上提高准确性）")
        self.mitm_pairs.setMaximumHeight(120)
        input_layout.addWidget(self.mitm_pairs)

        layout.addWidget(input_group)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)

        attack_btn = StyledButton("🎯 执行中间相遇攻击")
        attack_btn.clicked.connect(self.mitm_attack)
        layout.addWidget(attack_btn)

        layout.addStretch()
        return widget

    def _create_cbc_tab(self):
        widget = QWidget()
        layout = QVBoxLayout(widget)

        input_group = QGroupBox("加密参数")
        input_layout = QVBoxLayout(input_group)

        input_layout.addWidget(QLabel("明文字符串："))
        self.cbc_plain = QTextEdit()
        self.cbc_plain.setPlaceholderText("输入要加密的长字符串")
        self.cbc_plain.setMaximumHeight(60)
        input_layout.addWidget(self.cbc_plain)

        key_layout, self.cbc_key = self._create_input_field(
            "16位密钥：", "十六进制，如：12AB")
        input_layout.addLayout(key_layout)

        iv_layout, self.cbc_iv = self._create_input_field(
            "初始向量IV：", "16位十六进制，留空自动生成")
        input_layout.addLayout(iv_layout)

        layout.addWidget(input_group)

        # 篡改测试
        tamper_group = QGroupBox("🔧 密文篡改测试")
        tamper_layout = QVBoxLayout(tamper_group)

        index_layout = QHBoxLayout()
        index_layout.addWidget(QLabel("篡改位置："))
        self.tamper_index = QSpinBox()
        self.tamper_index.setRange(0, 100)
        index_layout.addWidget(self.tamper_index)
        index_layout.addWidget(QLabel("字节"))
        tamper_layout.addLayout(index_layout)

        value_layout, self.tamper_value = self._create_input_field(
            "篡改值：", "十六进制，00-FF")
        tamper_layout.addLayout(value_layout)

        layout.addWidget(tamper_group)

        # 按钮区
        btn_layout = QHBoxLayout()
        encrypt_btn = StyledButton("🔒 CBC加密")
        encrypt_btn.clicked.connect(self.cbc_encrypt)
        decrypt_btn = StyledButton("🔓 CBC解密")
        decrypt_btn.clicked.connect(self.cbc_decrypt)
        tamper_btn = StyledButton("⚡ 测试篡改")
        tamper_btn.clicked.connect(self.test_tamper)
        btn_layout.addWidget(encrypt_btn)
        btn_layout.addWidget(decrypt_btn)
        btn_layout.addWidget(tamper_btn)
        layout.addLayout(btn_layout)

        layout.addStretch()
        return widget

    # 原有的功能方法保持不变，这里由于篇幅限制省略
    # 请将您原有的 basic_encrypt, basic_decrypt 等方法复制到这里

    def basic_encrypt(self):
        try:
            plain = int(self.basic_plain.text().strip(), 16)
            key = int(self.basic_key.text().strip(), 16)
            cipher = SAES.encrypt_16bit(plain, key)
            self.result_text.setText(f"✅ 加密成功！\n\n🔸 明文：0x{plain:04X}\n🔸 密钥：0x{key:04X}\n🔸 密文：0x{cipher:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def basic_decrypt(self):
        try:
            cipher = int(self.basic_plain.text().strip(), 16)
            key = int(self.basic_key.text().strip(), 16)
            plain = SAES.decrypt_16bit(cipher, key)
            self.result_text.setText(f"✅ 解密成功！\n\n🔸 密文：0x{cipher:04X}\n🔸 密钥：0x{key:04X}\n🔸 明文：0x{plain:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def ascii_encrypt(self):
        try:
            text = self.ascii_text.toPlainText().strip()
            if not text:
                QMessageBox.warning(self, "错误", "请输入要加密的ASCII字符串")
                return
            key = int(self.ascii_key.text().strip(), 16)
            cipher = SAES.encrypt_ascii(text, key)
            self.result_text.setText(f"✅ ASCII加密成功！\n\n🔸 明文：{text}\n🔸 密钥：0x{key:04X}\n🔸 密文（ASCII）：{cipher}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def ascii_decrypt(self):
        try:
            cipher = self.ascii_text.toPlainText().strip()
            if not cipher:
                QMessageBox.warning(self, "错误", "请输入要解密的ASCII字符串")
                return
            key = int(self.ascii_key.text().strip(), 16)
            plain = SAES.decrypt_ascii(cipher, key)
            self.result_text.setText(f"✅ ASCII解密成功！\n\n🔸 密文：{cipher}\n🔸 密钥：0x{key:04X}\n🔸 明文：{plain}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def double_encrypt(self):
        try:
            plain = int(self.double_plain.text().strip(), 16)
            key = int(self.double_key.text().strip(), 16)
            cipher = SAES.double_encrypt(plain, key)
            self.result_text.setText(
                f"✅ 双重加密成功！\n\n🔸 明文：0x{plain:04X}\n🔸 32位密钥：0x{key:08X}\n🔸 密文：0x{cipher:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    # def double_decrypt(self):
    #     try:
    #         cipher = int(self.double_plain.text().strip(), 16)
    #         key = int(self.double_key.text().strip(), 16)
    #         plain = SAES.double_decrypt(cipher, key)
    #         self.result_text.setText(
    #             f"✅ 双重解密成功！\n\n🔸 密文：0x{cipher:04X}\n🔸 32位密钥：0x{key:08X}\n🔸 明文：0x{plain:04X}")
    #     except ValueError as e:
    #         QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")
    def double_encrypt(self):
        try:
            print("=== 开始双重加密调试 ===")
            plain_text = self.double_plain.text().strip()
            key_text = self.double_key.text().strip()
            print(f"明文输入: {plain_text}")
            print(f"密钥输入: {key_text}")

            plain = int(plain_text, 16)
            key = int(key_text, 16)
            print(f"明文转数字: 0x{plain:04X}")
            print(f"密钥转数字: 0x{key:08X}")

            cipher = SAES.double_encrypt(plain, key)
            print(f"加密结果: 0x{cipher:04X}")

            self.result_text.setText(
                f"✅ 双重加密成功！\n\n🔸 明文：0x{plain:04X}\n🔸 32位密钥：0x{key:08X}\n🔸 密文：0x{cipher:04X}")

        except Exception as e:
            print(f"!!! 异常信息: {str(e)}")
            print(f"!!! 异常类型: {type(e)}")
            import traceback
            print(f"!!! 完整堆栈: {traceback.format_exc()}")
            QMessageBox.warning(self, "错误", f"❌ 双重加密失败：{str(e)}")

    def double_decrypt(self):
        try:
            cipher_text = self.double_plain.text().strip()
            key_text = self.double_key.text().strip()

            if not cipher_text:
                QMessageBox.warning(self, "错误", "❌ 请输入16位密文（十六进制）")
                return

            if not key_text:
                QMessageBox.warning(self, "错误", "❌ 请输入32位密钥（十六进制）")
                return

            cipher = int(cipher_text, 16)
            key = int(key_text, 16)
            plain = SAES.double_decrypt(cipher, key)
            self.result_text.setText(
                f"✅ 双重解密成功！\n\n🔸 密文：0x{cipher:04X}\n🔸 32位密钥：0x{key:08X}\n🔸 明文：0x{plain:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def triple_encrypt(self):
        try:
            plain_text = self.triple_plain.text().strip()
            key_text = self.triple_key.text().strip()

            if not plain_text:
                QMessageBox.warning(self, "错误", "❌ 请输入16位明文（十六进制）")
                return

            if not key_text:
                QMessageBox.warning(self, "错误", "❌ 请输入密钥（十六进制）")
                return

            plain = int(plain_text, 16)
            key = int(key_text, 16)
            mode = 1 if self.triple_mode.currentIndex() == 0 else 2
            cipher = SAES.triple_encrypt(plain, key, mode)
            key_len = 32 if mode == 1 else 48
            self.result_text.setText(
                f"✅ 三重加密成功！\n\n🔸 明文：0x{plain:04X}\n🔸 {key_len}位密钥：0x{key:0{key_len // 4}X}\n🔸 密文：0x{cipher:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def triple_decrypt(self):
        try:
            cipher_text = self.triple_plain.text().strip()
            key_text = self.triple_key.text().strip()

            if not cipher_text:
                QMessageBox.warning(self, "错误", "❌ 请输入16位密文（十六进制）")
                return

            if not key_text:
                QMessageBox.warning(self, "错误", "❌ 请输入密钥（十六进制）")
                return

            cipher = int(cipher_text, 16)
            key = int(key_text, 16)
            mode = 1 if self.triple_mode.currentIndex() == 0 else 2
            plain = SAES.triple_decrypt(cipher, key, mode)
            key_len = 32 if mode == 1 else 48
            self.result_text.setText(
                f"✅ 三重解密成功！\n\n🔸 密文：0x{cipher:04X}\n🔸 {key_len}位密钥：0x{key:0{key_len // 4}X}\n🔸 明文：0x{plain:04X}")
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")

    def mitm_attack(self):
        try:
            lines = self.mitm_pairs.toPlainText().strip().split('\n')
            pairs = []
            for line in lines:
                if not line.strip():
                    continue
                p_str, c_str = line.strip().split(',')
                p = int(p_str.strip(), 16)
                c = int(c_str.strip(), 16)
                pairs.append((p, c))

            if len(pairs) < 1:
                QMessageBox.warning(self, "错误", "❌ 至少需要一个明密文对")
                return

            self.result_text.setText("🔄 正在执行中间相遇攻击...（可能需要几秒钟）")
            self.progress_bar.setVisible(True)
            QApplication.processEvents()

            # 使用工作线程执行攻击
            self.mitm_worker = MITMWorker(pairs)
            self.mitm_worker.finished.connect(self.on_mitm_finished)
            self.mitm_worker.start()

        except Exception as e:
            QMessageBox.warning(self, "错误", f"❌ 攻击过程出错：{str(e)}")

    def on_mitm_finished(self, result):
        """中间相遇攻击完成回调"""
        self.progress_bar.setVisible(False)

        if isinstance(result, str):  # 错误信息
            QMessageBox.warning(self, "错误", f"❌ 攻击失败：{result}")
            self.result_text.setText("❌ 攻击执行过程中出现错误")
        elif result:
            self.result_text.setText(
                f"🎉 攻击成功！\n\n"
                f"🔑 找到32位密钥：0x{result:08X}\n"
                f"🔸 K1：0x{(result >> 16) & 0xFFFF:04X}\n"
                f"🔸 K2：0x{result & 0xFFFF:04X}\n\n"
                f"💡 提示：使用此密钥进行双重加密验证"
            )
        else:
            self.result_text.setText("❌ 攻击失败，未找到匹配的密钥")

    def cbc_encrypt(self):
        try:
            plain_text = self.cbc_plain.toPlainText().strip()
            if not plain_text:
                QMessageBox.warning(self, "错误", "请输入要加密的明文")
                return

            key = int(self.cbc_key.text().strip(), 16)

            # 处理IV
            if self.cbc_iv.text().strip():
                iv = int(self.cbc_iv.text().strip(), 16)
            else:
                iv = random.randint(0, 0xFFFF)
                self.cbc_iv.setText(f"{iv:04X}")

            # 加密
            plain_bytes = plain_text.encode('ascii')
            cipher_bytes, iv = SAES.cbc_encrypt(plain_bytes, key, iv)
            self.stored_cipher = cipher_bytes
            self.stored_iv = iv

            cipher_hex = cipher_bytes.hex().upper()
            self.result_text.setText(
                f"✅ CBC加密成功！\n\n"
                f"🔸 明文：{plain_text}\n"
                f"🔸 密钥：0x{key:04X}\n"
                f"🔸 IV：0x{iv:04X}\n"
                f"🔸 密文长度：{len(cipher_bytes)}字节\n"
                f"🔸 密文（十六进制）：{cipher_hex}"
            )
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")
        except Exception as e:
            QMessageBox.warning(self, "错误", f"❌ 加密失败：{str(e)}")

    def cbc_decrypt(self):
        try:
            # 从结果文本中提取密文，或者使用存储的密文
            result_text = self.result_text.toPlainText()
            if "密文（十六进制）：" in result_text:
                cipher_hex = result_text.split('密文（十六进制）：')[-1].strip()
            elif hasattr(self, 'stored_cipher') and self.stored_cipher:
                cipher_hex = self.stored_cipher.hex().upper()
            else:
                QMessageBox.warning(self, "错误", "❌ 请先执行CBC加密获取密文")
                return

            cipher_bytes = bytes.fromhex(cipher_hex)
            key = int(self.cbc_key.text().strip(), 16)
            iv = int(self.cbc_iv.text().strip(), 16)

            plain_bytes = SAES.cbc_decrypt(cipher_bytes, key, iv)
            plain_text = plain_bytes.decode('ascii', errors='replace')

            self.result_text.setText(
                f"✅ CBC解密成功！\n\n"
                f"🔸 密文长度：{len(cipher_bytes)}字节\n"
                f"🔸 密钥：0x{key:04X}\n"
                f"🔸 IV：0x{iv:04X}\n"
                f"🔸 解密明文：{plain_text}"
            )
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")
        except Exception as e:
            QMessageBox.warning(self, "错误", f"❌ 解密失败：{str(e)}")

    def test_tamper(self):
        if not hasattr(self, 'stored_cipher') or not self.stored_cipher:
            QMessageBox.warning(self, "错误", "❌ 请先执行CBC加密获取密文")
            return

        try:
            # 复制原始密文并篡改
            tamper_idx = self.tamper_index.value()
            tamper_val = int(self.tamper_value.text().strip(), 16)

            if tamper_idx >= len(self.stored_cipher):
                QMessageBox.warning(self, "错误", f"❌ 篡改位置超出密文长度（最大{len(self.stored_cipher) - 1}）")
                return

            # 篡改密文
            tampered_cipher = bytearray(self.stored_cipher)
            original_val = tampered_cipher[tamper_idx]
            tampered_cipher[tamper_idx] = tamper_val
            tampered_cipher = bytes(tampered_cipher)

            # 解密篡改后的密文
            key = int(self.cbc_key.text().strip(), 16)
            plain_bytes = SAES.cbc_decrypt(tampered_cipher, key, self.stored_iv)
            plain_text = plain_bytes.decode('ascii', errors='replace')

            self.result_text.setText(
                f"🔧 CBC密文篡改测试结果！\n\n"
                f"📊 基本信息：\n"
                f"   • 原始密文长度：{len(self.stored_cipher)}字节\n"
                f"   • 篡改位置：第{tamper_idx}字节\n"
                f"   • 篡改前值：0x{original_val:02X}\n"
                f"   • 篡改后值：0x{tamper_val:02X}\n\n"
                f"🔍 解密结果：\n"
                f"   • 篡改后解密明文：{plain_text}\n\n"
                f"💡 说明：\n"
                f"   • CBC模式下，单个密文块篡改会影响当前块和下一块的解密结果\n"
                f"   • 错误传播是CBC模式的重要安全特性"
            )
        except ValueError as e:
            QMessageBox.warning(self, "错误", f"❌ 输入无效：{str(e)}")
        except Exception as e:
            QMessageBox.warning(self, "错误", f"❌ 测试失败：{str(e)}")

    # 其他方法如 ascii_encrypt, double_encrypt 等请按相同模式美化输出
    # 由于篇幅限制，这里只展示两个示例，您需要将其他方法也进行类似美化


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setFont(QFont("Arial", 10))
    window = SAESGUI()
    window.show()
    sys.exit(app.exec_())