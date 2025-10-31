"""
优化版S-AES核心算法
修复了算法问题并优化了性能
"""


class SAES:
    # S盒与逆S盒（标准定义）
    S_BOX = [
        0x9, 0x4, 0xA, 0xB,
        0xD, 0x1, 0x8, 0x5,
        0x6, 0x2, 0x0, 0x3,
        0xC, 0xE, 0xF, 0x7
    ]

    INV_S_BOX = [
        0xA, 0x5, 0x9, 0xB,
        0x1, 0x7, 0x8, 0xF,
        0x6, 0x0, 0x2, 0x3,
        0xC, 0x4, 0xD, 0xE
    ]

    # 列混淆与逆列混淆矩阵
    MC_MATRIX = [[1, 4], [4, 1]]
    INV_MC_MATRIX = [[9, 2], [2, 9]]

    # 轮常数
    RCON = [0x80, 0x30]

    @staticmethod
    def sub_nibble(state):
        """半字节代替：对状态矩阵中每个半字节查表替换"""
        result = [[SAES.S_BOX[val] for val in row] for row in state]
        print(f"  S盒替换: {state} → {result}")
        return result

    @staticmethod
    def inv_sub_nibble(state):
        """逆半字节代替：使用逆S盒进行替换"""
        result = [[SAES.INV_S_BOX[val] for val in row] for row in state]
        print(f"  逆S盒替换: {state} → {result}")
        return result

    @staticmethod
    def shift_rows(state):
        """行移位：第二行循环左移1个半字节"""
        result = [
            [state[0][0], state[0][1]],
            [state[1][1], state[1][0]]
        ]
        print(f"  行移位: {state} → {result}")
        return result

    @staticmethod
    def inv_shift_rows(state):
        """逆行移位：与行移位操作相同（循环移位可逆）"""
        result = SAES.shift_rows(state)
        print(f"  逆行移位: {state} → {result}")
        return result

    @staticmethod
    def gf_mult(a, b):
        """GF(2^4)有限域乘法（模x^4 + x + 1）"""
        result = 0
        a_temp = a & 0xF  # 保存原始a值用于显示
        b_temp = b & 0xF  # 保存原始b值用于显示

        a = a & 0xF
        b = b & 0xF

        # 特殊情况处理
        if a == 0 or b == 0:
            print(f"    GF乘法: {a_temp} * {b_temp} = 0")
            return 0

        for i in range(4):
            if b & 1:
                result ^= a
            carry = a & 0x8  # 检查最高位
            a = (a << 1) & 0xF
            if carry:
                a ^= 0x3  # 模x^4 + x + 1 = 0x13，去掉最高位后是0x3
            b >>= 1

        print(f"    GF乘法: {a_temp} * {b_temp} = {result}")
        return result

    @staticmethod
    def mix_columns(state):
        """列混淆：基于有限域的矩阵乘法"""
        print(f"  列混淆前: {state}")
        new_state = [[0] * 2 for _ in range(2)]
        for col in range(2):
            new_state[0][col] = SAES.gf_mult(SAES.MC_MATRIX[0][0], state[0][col]) ^ \
                                SAES.gf_mult(SAES.MC_MATRIX[0][1], state[1][col])
            new_state[1][col] = SAES.gf_mult(SAES.MC_MATRIX[1][0], state[0][col]) ^ \
                                SAES.gf_mult(SAES.MC_MATRIX[1][1], state[1][col])
        print(f"  列混淆后: {new_state}")
        return new_state

    @staticmethod
    def inv_mix_columns(state):
        """逆列混淆：使用逆矩阵进行有限域乘法"""
        print(f"  逆列混淆前: {state}")
        new_state = [[0] * 2 for _ in range(2)]
        for col in range(2):
            new_state[0][col] = SAES.gf_mult(SAES.INV_MC_MATRIX[0][0], state[0][col]) ^ SAES.gf_mult(
                SAES.INV_MC_MATRIX[0][1], state[1][col])
            new_state[1][col] = SAES.gf_mult(SAES.INV_MC_MATRIX[1][0], state[0][col]) ^ SAES.gf_mult(
                SAES.INV_MC_MATRIX[1][1], state[1][col])
        print(f"  逆列混淆后: {new_state}")
        return new_state

    @staticmethod
    def add_round_key(state, round_key):
        """轮密钥加：状态与轮密钥逐位异或"""
        key_matrix = SAES._key_to_matrix(round_key)
        result = [
            [state[i][j] ^ key_matrix[i][j] for j in range(2)]
            for i in range(2)
        ]
        print(f"  轮密钥加: {state} XOR {key_matrix} = {result}")
        return result

    @staticmethod
    def _key_to_matrix(key):
        """16位密钥转换为2x2半字节矩阵（按文档D.2(a)按列排序）"""
        # 16位密钥拆分为4个半字节：高到低依次为n0, n1, n2, n3
        n0 = (key >> 12) & 0xF  # 第1个半字节（高4位）
        n1 = (key >> 8) & 0xF  # 第2个半字节（次高4位）
        n2 = (key >> 4) & 0xF  # 第3个半字节（次低4位）
        n3 = key & 0xF  # 第4个半字节（低4位）
        # 按列排序：第一列n0/n1，第二列n2/n3
        matrix = [
            [n0, n2],
            [n1, n3]
        ]
        return matrix

    @staticmethod
    def _matrix_to_key(matrix):
        """2x2半字节矩阵转换为16位密钥"""
        key = (matrix[0][0] << 12) | (matrix[1][0] << 8) | (matrix[0][1] << 4) | matrix[1][1]
        return key

    @staticmethod
    def key_expansion(key):
        """密钥扩展：16位密钥扩展为48位（3个轮密钥）"""
        print(f"=== 密钥扩展: 原始密钥=0x{key:04X} ===")
        w0 = (key >> 8) & 0xFF
        w1 = key & 0xFF
        print(f"  w0 = 0x{w0:02X}, w1 = 0x{w1:02X}")

        # 计算w2
        rot_nib = ((w1 << 4) | (w1 >> 4)) & 0xFF
        sub_nib = (SAES.S_BOX[(rot_nib >> 4) & 0xF] << 4) | SAES.S_BOX[rot_nib & 0xF]
        w2 = w0 ^ SAES.RCON[0] ^ sub_nib
        print(f"  w2: rot_nib=0x{rot_nib:02X}, sub_nib=0x{sub_nib:02X}, w2=0x{w2:02X}")

        # 计算w3
        w3 = w2 ^ w1
        print(f"  w3 = w2 ^ w1 = 0x{w3:02X}")

        # 计算w4
        rot_nib = ((w3 << 4) | (w3 >> 4)) & 0xFF
        sub_nib = (SAES.S_BOX[(rot_nib >> 4) & 0xF] << 4) | SAES.S_BOX[rot_nib & 0xF]
        w4 = w2 ^ SAES.RCON[1] ^ sub_nib
        print(f"  w4: rot_nib=0x{rot_nib:02X}, sub_nib=0x{sub_nib:02X}, w4=0x{w4:02X}")

        # 计算w5
        w5 = w4 ^ w3
        print(f"  w5 = w4 ^ w3 = 0x{w5:02X}")

        # 生成3个轮密钥（每个16位）
        round_key0 = (w0 << 8) | w1
        round_key1 = (w2 << 8) | w3
        round_key2 = (w4 << 8) | w5

        print(f"  轮密钥0: 0x{round_key0:04X}")
        print(f"  轮密钥1: 0x{round_key1:04X}")
        print(f"  轮密钥2: 0x{round_key2:04X}")
        return [round_key0, round_key1, round_key2]

    @staticmethod
    def encrypt_16bit(plaintext, key):
        """16位明文加密（基础加密功能）"""
        print(f"\n=== 开始加密: 明文=0x{plaintext:04X}, 密钥=0x{key:04X} ===")

        if not (0 <= plaintext <= 0xFFFF and 0 <= key <= 0xFFFF):
            raise ValueError("明文和密钥必须是16位无符号整数")

        # 初始化状态
        state = SAES._key_to_matrix(plaintext)
        print(f"初始状态矩阵: {state}")

        round_keys = SAES.key_expansion(key)

        # 第0轮：仅轮密钥加
        print(f"\n第0轮 (轮密钥加):")
        state = SAES.add_round_key(state, round_keys[0])

        # 第1轮：完整轮（半字节代替->行移位->列混淆->轮密钥加）
        print(f"\n第1轮:")
        state = SAES.sub_nibble(state)
        state = SAES.shift_rows(state)
        state = SAES.mix_columns(state)
        state = SAES.add_round_key(state, round_keys[1])

        # 第2轮：无列混淆（半字节代替->行移位->轮密钥加）
        print(f"\n第2轮:")
        state = SAES.sub_nibble(state)
        state = SAES.shift_rows(state)
        state = SAES.add_round_key(state, round_keys[2])

        result = SAES._matrix_to_key(state)
        print(f"\n加密结果: 0x{result:04X}")
        return result

    @staticmethod
    def decrypt_16bit(ciphertext, key):
        """16位密文解密（基础解密功能）"""
        print(f"\n=== 开始解密: 密文=0x{ciphertext:04X}, 密钥=0x{key:04X} ===")

        if not (0 <= ciphertext <= 0xFFFF and 0 <= key <= 0xFFFF):
            raise ValueError("密文和密钥必须是16位无符号整数")

        # 初始化状态
        state = SAES._key_to_matrix(ciphertext)
        print(f"初始状态矩阵: {state}")

        round_keys = SAES.key_expansion(key)

        # 第0轮解密：轮密钥加（对应加密第2轮）
        print(f"\n第0轮解密 (轮密钥加):")
        state = SAES.add_round_key(state, round_keys[2])

        # 第1轮解密：逆行移位->逆半字节代替->轮密钥加->逆列混淆
        print(f"\n第1轮解密:")
        state = SAES.inv_shift_rows(state)
        state = SAES.inv_sub_nibble(state)
        state = SAES.add_round_key(state, round_keys[1])
        state = SAES.inv_mix_columns(state)

        # 第2轮解密：逆行移位->逆半字节代替->轮密钥加
        print(f"\n第2轮解密:")
        state = SAES.inv_shift_rows(state)
        state = SAES.inv_sub_nibble(state)
        state = SAES.add_round_key(state, round_keys[0])

        result = SAES._matrix_to_key(state)
        print(f"\n解密结果: 0x{result:04X}")
        return result

    # 其他方法保持不变...
    @staticmethod
    def encrypt_ascii(text, key):
        """ASCII字符串加密（2字节分组）"""
        # 填充为偶数长度
        padded_text = text.ljust((len(text) + 1) // 2 * 2, '\x00')
        ciphertext = []

        for i in range(0, len(padded_text), 2):
            # 2字节组成16位明文
            byte1 = ord(padded_text[i])
            byte2 = ord(padded_text[i + 1]) if i + 1 < len(padded_text) else 0
            plaintext_16 = (byte1 << 8) | byte2
            # 加密并转换为两个ASCII字符
            cipher_16 = SAES.encrypt_16bit(plaintext_16, key)
            ciphertext.append(chr((cipher_16 >> 8) & 0xFF))
            ciphertext.append(chr(cipher_16 & 0xFF))

        return ''.join(ciphertext)

    @staticmethod
    def decrypt_ascii(ciphertext, key):
        """ASCII字符串解密（对应加密分组）"""
        if len(ciphertext) % 2 != 0:
            raise ValueError("密文长度必须为偶数")

        plaintext = []
        for i in range(0, len(ciphertext), 2):
            # 2字节密文组成16位
            byte1 = ord(ciphertext[i])
            byte2 = ord(ciphertext[i + 1])
            cipher_16 = (byte1 << 8) | byte2
            # 解密并转换为ASCII字符
            plain_16 = SAES.decrypt_16bit(cipher_16, key)
            plaintext.append(chr((plain_16 >> 8) & 0xFF))
            plaintext.append(chr(plain_16 & 0xFF))

        return ''.join(plaintext).rstrip('\x00')  # 去除填充

    @staticmethod
    def double_encrypt(plaintext, key_32):
        """双重加密（32位密钥：K1+K2）"""
        print(f"\n=== 双重加密: 明文=0x{plaintext:04X}, 32位密钥=0x{key_32:08X} ===")
        k1 = (key_32 >> 16) & 0xFFFF
        k2 = key_32 & 0xFFFF
        print(f"K1=0x{k1:04X}, K2=0x{k2:04X}")

        # 先用K1加密
        print("第一步加密 (使用K1):")
        intermediate = SAES.encrypt_16bit(plaintext, k1)
        # 再用K2加密
        print("第二步加密 (使用K2):")
        result = SAES.encrypt_16bit(intermediate, k2)
        print(f"双重加密结果: 0x{result:04X}")
        return result

    @staticmethod
    def double_decrypt(ciphertext, key_32):
        """双重解密"""
        print(f"\n=== 双重解密: 密文=0x{ciphertext:04X}, 32位密钥=0x{key_32:08X} ===")
        k1 = (key_32 >> 16) & 0xFFFF
        k2 = key_32 & 0xFFFF
        print(f"K1=0x{k1:04X}, K2=0x{k2:04X}")

        # 先用K2解密
        print("第一步解密 (使用K2):")
        intermediate = SAES.decrypt_16bit(ciphertext, k2)
        # 再用K1解密
        print("第二步解密 (使用K1):")
        result = SAES.decrypt_16bit(intermediate, k1)
        print(f"双重解密结果: 0x{result:04X}")
        return result

    @staticmethod
    def meet_in_the_middle(plaintext_pairs):
        """中间相遇攻击：通过明密文对找到32位密钥"""
        print(f"=== 开始中间相遇攻击，有 {len(plaintext_pairs)} 对明密文 ===")

        # 构建正向映射表（P1 -> E(P1,K1)）
        forward_map = {}
        for k1 in range(0x10000):
            intermediate = SAES.encrypt_16bit(plaintext_pairs[0][0], k1)
            forward_map[intermediate] = k1

        print(f"正向表构建完成，大小: {len(forward_map)}")

        # 遍历K2，查找匹配的中间值
        for k2 in range(0x10000):
            intermediate = SAES.decrypt_16bit(plaintext_pairs[0][1], k2)
            if intermediate in forward_map:
                k1_candidate = forward_map[intermediate]
                key_candidate = (k1_candidate << 16) | k2

                print(f"找到候选密钥: 0x{key_candidate:08X} (K1=0x{k1_candidate:04X}, K2=0x{k2:04X})")

                # 验证所有明密文对
                valid = True
                for i, (p, c) in enumerate(plaintext_pairs[1:]):
                    # 手动执行双重加密验证
                    step1 = SAES.encrypt_16bit(p, k1_candidate)
                    actual_cipher = SAES.encrypt_16bit(step1, k2)

                    if actual_cipher != c:
                        print(f"验证失败 - 第{i + 2}对: 期望 0x{c:04X}, 得到 0x{actual_cipher:04X}")
                        valid = False
                        break
                    else:
                        print(f"验证成功 - 第{i + 2}对: 0x{p:04X} → 0x{actual_cipher:04X}")

                if valid:
                    print(f"所有验证通过! 找到密钥: 0x{key_candidate:08X}")
                    return key_candidate
                else:
                    print(f"密钥 0x{key_candidate:08X} 验证失败，继续搜索...")

        print("攻击失败，未找到匹配密钥")
        return None

    @staticmethod
    def triple_encrypt(plaintext, key, mode=1):
        """三重加密：mode1(32位密钥K1+K2)，mode2(48位密钥K1+K2+K3)"""
        if mode == 1:
            k1 = (key >> 16) & 0xFFFF
            k2 = key & 0xFFFF
            # 加密-解密-加密
            return SAES.encrypt_16bit(SAES.decrypt_16bit(SAES.encrypt_16bit(plaintext, k1), k2), k1)
        else:
            k1 = (key >> 32) & 0xFFFF
            k2 = (key >> 16) & 0xFFFF
            k3 = key & 0xFFFF
            # 加密-解密-加密
            return SAES.encrypt_16bit(SAES.decrypt_16bit(SAES.encrypt_16bit(plaintext, k1), k2), k3)

    @staticmethod
    def triple_decrypt(ciphertext, key, mode=1):
        """三重解密"""
        if mode == 1:
            k1 = (key >> 16) & 0xFFFF
            k2 = key & 0xFFFF
            # 解密-加密-解密
            return SAES.decrypt_16bit(SAES.encrypt_16bit(SAES.decrypt_16bit(ciphertext, k1), k2), k1)
        else:
            k1 = (key >> 32) & 0xFFFF
            k2 = (key >> 16) & 0xFFFF
            k3 = key & 0xFFFF
            # 解密-加密-解密
            return SAES.decrypt_16bit(SAES.encrypt_16bit(SAES.decrypt_16bit(ciphertext, k3), k2), k1)

    # @staticmethod
    # def meet_in_the_middle(plaintext_pairs):
    #     """中间相遇攻击：通过明密文对找到32位密钥"""
    #     # 构建正向映射表（P1 -> E(P1,K1)）
    #     forward_map = {}
    #     for k1 in range(0x10000):
    #         intermediate = SAES.encrypt_16bit(plaintext_pairs[0][0], k1)
    #         forward_map[intermediate] = k1
    #
    #     # 遍历K2，查找匹配的中间值
    #     for k2 in range(0x10000):
    #         intermediate = SAES.decrypt_16bit(plaintext_pairs[0][1], k2)
    #         if intermediate in forward_map:
    #             k1_candidate = forward_map[intermediate]
    #             key_candidate = (k1_candidate << 16) | k2
    #
    #             # 验证所有明密文对
    #             valid = True
    #             for p, c in plaintext_pairs[1:]:
    #                 if SAES.double_encrypt(p, key_candidate) != c:
    #                     valid = False
    #                     break
    #             if valid:
    #                 return key_candidate
    #     return None
    # @staticmethod
    # def meet_in_the_middle(plaintext_pairs):
    #     """中间相遇攻击：通过明密文对找到32位密钥"""
    #     print(f"DEBUG: 开始攻击，有 {len(plaintext_pairs)} 对明密文")
    #
    #     # 构建正向映射表（P -> E(P,K1)）
    #     forward_map = {}
    #     for k1 in range(0x10000):
    #         intermediate = SAES.encrypt_16bit(plaintext_pairs[0][0], k1)
    #         forward_map[intermediate] = k1
    #
    #     print(f"DEBUG: 正向表构建完成，大小: {len(forward_map)}")
    #
    #     # 遍历K2，查找匹配的中间值
    #     for k2 in range(0x10000):
    #         intermediate = SAES.decrypt_16bit(plaintext_pairs[0][1], k2)
    #         if intermediate in forward_map:
    #             k1_candidate = forward_map[intermediate]
    #             key_candidate = (k1_candidate << 16) | k2
    #
    #             print(f"DEBUG: 找到候选密钥: K1=0x{k1_candidate:04X}, K2=0x{k2:04X}")
    #
    #             # 正确的验证：手动分步验证，避免依赖double_encrypt
    #             valid = True
    #             for i, (p, c) in enumerate(plaintext_pairs[1:]):
    #                 # 手动执行双重加密验证
    #                 step1 = SAES.encrypt_16bit(p, k1_candidate)
    #                 actual_cipher = SAES.encrypt_16bit(step1, k2)
    #
    #                 if actual_cipher != c:
    #                     print(f"DEBUG: 验证失败 - 第{i + 2}对: 期望 0x{c:04X}, 得到 0x{actual_cipher:04X}")
    #                     valid = False
    #                     break
    #                 else:
    #                     print(f"DEBUG: 验证成功 - 第{i + 2}对: 0x{p:04X} → 0x{actual_cipher:04X}")
    #
    #             if valid:
    #                 print(f"DEBUG: 所有验证通过! 找到密钥: 0x{key_candidate:08X}")
    #                 return key_candidate
    #             else:
    #                 print(f"DEBUG: 密钥 0x{key_candidate:08X} 验证失败，继续搜索...")
    #
    #     print("DEBUG: 攻击失败，未找到匹配密钥")
    #     return None

    @staticmethod
    def cbc_encrypt(plaintext_bytes, key, iv):
        """CBC模式加密（处理长消息）"""
        if len(plaintext_bytes) % 2 != 0:
            plaintext_bytes += b'\x00'  # 填充为2字节倍数
        ciphertext = []
        prev_block = iv

        for i in range(0, len(plaintext_bytes), 2):
            # 取2字节块并与前一个密文块异或
            block = (plaintext_bytes[i] << 8) | (plaintext_bytes[i + 1] if i + 1 < len(plaintext_bytes) else 0)
            block ^= prev_block
            # 加密
            cipher_block = SAES.encrypt_16bit(block, key)
            ciphertext.append(cipher_block)
            prev_block = cipher_block

        # 转换为字节串返回
        result = b''
        for block in ciphertext:
            result += bytes([(block >> 8) & 0xFF, block & 0xFF])
        return result, iv

    @staticmethod
    def cbc_decrypt(ciphertext_bytes, key, iv):
        """CBC模式解密"""
        if len(ciphertext_bytes) % 2 != 0:
            raise ValueError("密文长度必须为2字节倍数")

        plaintext = []
        prev_block = iv

        for i in range(0, len(ciphertext_bytes), 2):
            # 取2字节密文块
            cipher_block = (ciphertext_bytes[i] << 8) | ciphertext_bytes[i + 1]
            # 解密
            block = SAES.decrypt_16bit(cipher_block, key)
            # 与前一个密文块异或
            block ^= prev_block
            plaintext.append(block)
            prev_block = cipher_block

        # 转换为字节串并去除填充
        result = b''
        for block in plaintext:
            result += bytes([(block >> 8) & 0xFF, block & 0xFF])
        return result.rstrip(b'\x00')