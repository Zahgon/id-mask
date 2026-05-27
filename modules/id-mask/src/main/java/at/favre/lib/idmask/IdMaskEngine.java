package at.favre.lib.idmask;

import at.favre.lib.bytes.Bytes;
import at.favre.lib.hkdf.HKDF;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.InvalidKeyException;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Objects;

/**
 * The underlying engine responsible for encrypting the provided id.
 * <p>
 * IdMaskEngines are thread safe.
 */
public interface IdMaskEngine {

    /**
     * Mask (or encrypt) given id as bytes. This process is reversible with {@link #unmask(CharSequence)}
     *
     * @param plainId (aka plaintext) to mask
     * @return masked (aka cipher text)
     * @throws IllegalArgumentException if basic parameter validation fails
     */
    CharSequence mask(byte[] plainId);

    /**
     * Unmask (or decrypt) given masked id.
     *
     * @param maskedId to unmask
     * @return unmasked, plain id as passed in {@link #mask(byte[])}
     * @throws IdMaskSecurityException  if used secret key, authentication tag, or version identifiers are incorrect
     * @throws IllegalArgumentException if basic parameter validation fails
     */
    byte[] unmask(CharSequence maskedId);

    /**
     * Internal maximal engine id used in version byte
     */
    //4 bit or 0-15
    int MAX_ENGINE_ID = 0x0F;

    /**
     * Internal maximal key id used in version byte
     */
    //4 bit or 0-15
    int MAX_KEY_ID = 0x0F;

    /**
     * Base implementation of the engine
     */
    abstract class BaseEngine {

        static int MAX_MASKED_ID_ENCODED_LENGTH = 768;

        static int MIN_MASKED_ID_ENCODED_LENGTH = 8;

        private ThreadLocal<Cipher> cipherWrapper = new ThreadLocal<>();

        final Provider provider;

        final SecureRandom secureRandom;

        final ByteToTextEncoding encoding;

        final HKDF hkdf;

        final KeyManager keyManager;

        final boolean randomizeIds;

        final boolean autoWipeMemory;

        final int supportedIdByteLength;

        BaseEngine(int supportedIdByteLength, KeyManager keyManager, Provider provider, SecureRandom secureRandom, ByteToTextEncoding encoding, boolean randomizeIds, boolean autoWipeMemory) {
            this.hkdf = HKDF.fromHmacSha512();
            this.provider = provider;
            this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom");
            this.encoding = Objects.requireNonNull(encoding, "encoding");
            this.keyManager = KeyManager.CachedKdfConverter.wrap(keyManager, new KeyManager.CachedKdfConverter.KdfConverter() {

                @Override
                public byte[] convert(KeyManager.IdSecretKey original) {
                    throw new UnsupportedOperationException("STUB: not implemented");
                }
            });
            this.randomizeIds = randomizeIds;
            this.autoWipeMemory = autoWipeMemory;
            this.supportedIdByteLength = supportedIdByteLength;
        }

        /**
         * The used cipher algorithm transformation
         *
         * @return cipher transformation
         */
        protected abstract String getCipherAlgorithm();

        /**
         * Return the engine id. Every implementation or crypto scheme should have its own id which will be
         * encoded with the version byte. An id must be checked against the engine id if it is the correct one.
         *
         * @return 4bit engine id (0-15)
         */
        protected abstract byte engineId();

        /**
         * Get the supported byte length of ids that can be handled by the engine
         *
         * @return byte length
         */
        int getSupportedIdByteLength() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Create entropy bytes for further cryptographic functions
         *
         * @param size of the entropy
         * @return entropy bytes
         */
        byte[] getEntropyBytes(int size) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        synchronized Cipher getCipher() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Parameter input validation for masked ids
         *
         * @param maskedId to validate
         * @throws IllegalArgumentException if input is not valid
         */
        void checkInput(CharSequence maskedId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Creates a version byte encoding keyId and cipherText
         *
         * @param keyId      to encode in version (encoded to first 4 bit)
         * @param cipherText to encode in version (encoded to last 4 bit)
         * @return version byte
         */
        byte createVersionByte(byte keyId, byte[] cipherText) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        byte getKeyIdFromVersion(byte obfuscatedVersion, byte[] cipherText) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        byte getEngineIdFromVersion(byte obfuscatedVersion, byte[] cipherText) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        byte[] getCurrentIdKey() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        byte[] getKeyForId(byte keyId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Checks given version byte if it matches current implementation
         *
         * @param version    to decode
         * @param cipherText used to de obfuscate version byte
         * @return secret key to decode
         */
        byte[] checkAndGetCurrentKey(byte version, byte[] cipherText) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * This schema uses the following cryptographic primitives:
     *
     * <ul>
     * <li>AES-128 + ECB + No Padding</li>
     * </ul>
     * <p>
     * Using the a full 16 byte AES block, we create a message containing of the 8 byte id (ie. the plaintext) and an 8 byte
     * reference value. Then we encrypt it with AES/ECB (since we encrypt only a single block, a block mode using an IV like CBC
     * wouldn't make a difference):
     *
     * <pre>
     *     message_d = ( refValue_1a | id )
     *     maskedId_d = ciphertext_d = AES_ECB( message_d )
     * </pre>
     * <p>
     * When decrypting, we compare the reference value, and if it has changed we discard the id, since either the key is incorrect,
     * or this was a forgery attempt:
     * <pre>
     *     AES_ECB( maskedId_d ) = refValue_1b | id
     *     refValue_1a == refValue_1b
     * </pre>
     *
     * <h3>Deterministic</h3>
     * <p>
     * In the deterministic mode the reference value is just a 8 byte long array of zeros.
     *
     * <h3>Randomized</h3>
     * <p>
     * In the randomized mode the reference value is a random 8 byte long array. Because the decryption requires knowledge
     * of this value it will be prepended to the cipher text:
     * <pre>
     *     ciphertext_r = AES_ECB( refValue_rnd | id )
     *     maskedId_r = refValue_rnd | ciphertext_r
     * </pre>
     *
     * <h3>Versione Byte</h3>
     * Both modes have a version byte prepended which will be xor-ed with the first byte of the cipher text for simple obfuscation:
     * <pre>
     *     obfuscated_version_byte = version_byte ^ ciphertext[0]
     * </pre>
     * Finally the message looks like this:
     * <pre>
     *     maskeId_msg_d = obfuscated_version_byte | maskedId_d
     * </pre>
     * and
     * <pre>
     *     maskeId_msg_r = obfuscated_version_byte | maskedId_r
     * </pre>
     * for randomized encryption.
     */
    @SuppressWarnings("WeakerAccess")
    final class EightByteEncryptionEngine extends BaseEngine implements IdMaskEngine {

        private static final String ALGORITHM = "AES/ECB/NoPadding";

        private static final int ENGINE_ID = 0;

        EightByteEncryptionEngine(KeyManager keyManager) {
            this(keyManager, null, new SecureRandom(), new ByteToTextEncoding.Base64Url(), false, false);
        }

        public EightByteEncryptionEngine(KeyManager keyManager, Provider provider, SecureRandom secureRandom, ByteToTextEncoding encoding, boolean randomizeIds, boolean autoWipeMemory) {
            super(8, keyManager, provider, secureRandom, encoding, randomizeIds, autoWipeMemory);
        }

        @Override
        public CharSequence mask(byte[] plainId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public byte[] unmask(CharSequence maskedId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        protected String getCipherAlgorithm() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        protected byte engineId() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Engine for handling 16-byte long ids.
     * <p>
     * This schema uses the following cryptographic primitives:
     *
     * <ul>
     * <li>AES-128 + CBC</li>
     * <li>HMAC-SHA256</li>
     * <li>HKDF-HMAC-SHA512</li>
     * </ul>
     * <p>
     * The basic scheme works as follows:
     * <p>
     * First create the required keys and nonce:
     *
     * <pre>
     * okm = hkdf.expand(key, entropy, 64);
     * key_s = okm[0-16];
     * iv_s = okm[16-32];
     * mac_key_s = okm[32-64];
     *
     * key ......... provided secret key
     * entropy ..... 8 byte value. For randomized-ids it is a random value, otherwise zero bytes
     * </pre>
     * <p>
     * Then encrypt the id:
     *
     * <pre>
     * ciphertext = AES_CBC( iv_s , id ^ entropy)
     * mac = HMAC(ciphertext)
     * maskedId_msg= ciphertext | mac[0-8]
     *
     * id .......... id to mask (aka plaintext)
     * </pre>
     * <p>
     * optionally if randomized ids are enabled, also append `entropy` to the output:
     *
     * <pre>
     * maskedId_msg_r = entropy | maskedId_msg
     * </pre>
     * <p>
     * Finally append the version byte (see explanation in 8 byte schema). Use either the randomized or deterministic version:
     *
     * <pre>
     * maskeId_msg_r = obfuscated_version_byte | maskedId_msg_r
     * maskeId_msg_d = obfuscated_version_byte | maskedId_msg
     * </pre>
     */
    @SuppressWarnings("WeakerAccess")
    final class SixteenByteEngine extends BaseEngine implements IdMaskEngine {

        private static final String ALGORITHM = "AES/CBC/NoPadding";

        private static final String HMAC_ALGORITHM = "HmacSHA256";

        private static final int MAC_LENGTH_SHORT = 8;

        private static final int MAC_LENGTH_LONG = 16;

        private static final int ENGINE_ID = 1;

        private final boolean highSecurityMode;

        private ThreadLocal<Mac> macThreadLocal = new ThreadLocal<>();

        SixteenByteEngine(KeyManager keyManager) {
            this(keyManager, false, new ByteToTextEncoding.Base64Url(), new SecureRandom(), null, false, false);
        }

        public SixteenByteEngine(KeyManager keyManager, boolean highSecurityMode, ByteToTextEncoding encoding, SecureRandom secureRandom, Provider provider, boolean randomizeIds, boolean autoWipeMemory) {
            super(16, keyManager, provider, secureRandom, encoding, randomizeIds, autoWipeMemory);
            this.highSecurityMode = highSecurityMode;
        }

        @SuppressWarnings("Duplicates")
        @Override
        public CharSequence mask(byte[] plainId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @SuppressWarnings("Duplicates")
        @Override
        public byte[] unmask(CharSequence maskedId) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        private void checkDecodedLength(int size) {
            int expectedLength = 1 + getSupportedIdByteLength() + (randomizeIds ? getSupportedIdByteLength() : 0) + getMacLength();
            if (size != expectedLength) {
                throw new IllegalArgumentException("unexpected message id length " + size + " - expected " + expectedLength);
            }
        }

        private int getMacLength() {
            return highSecurityMode ? MAC_LENGTH_LONG : MAC_LENGTH_SHORT;
        }

        private byte[] macCipherText(byte[] rawEncryptionKey, byte[] cipherText, byte[] iv, byte[] associatedData) {
            SecretKey macKey = createMacKey(rawEncryptionKey);
            try {
                Mac hmac = createHmacInstance();
                hmac.init(macKey);
                hmac.update(iv);
                hmac.update(cipherText);
                if (associatedData != null) {
                    hmac.update(associatedData);
                }
                return hmac.doFinal();
            } catch (InvalidKeyException e) {
                // due to key generation in createMacKey(byte[]) this actually can not happen
                throw new IllegalStateException("error during HMAC calculation");
            }
        }

        private SecretKey createMacKey(byte[] rawEncryptionKey) {
            byte[] derivedMacKey = HKDF.fromHmacSha256().expand(rawEncryptionKey, Bytes.from("macKey").array(), 32);
            return new SecretKeySpec(derivedMacKey, HMAC_ALGORITHM);
        }

        private synchronized Mac createHmacInstance() {
            Mac mac = macThreadLocal.get();
            if (mac == null) {
                try {
                    if (provider != null) {
                        mac = Mac.getInstance(HMAC_ALGORITHM, provider);
                    } else {
                        mac = Mac.getInstance(HMAC_ALGORITHM);
                    }
                } catch (Exception e) {
                    throw new IllegalStateException("could not get cipher instance", e);
                }
                macThreadLocal.set(mac);
                return macThreadLocal.get();
            } else {
                return mac;
            }
        }

        @Override
        protected String getCipherAlgorithm() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        protected byte engineId() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }
}
