package at.favre.lib.idmask;

import at.favre.lib.bytes.Bytes;
import javax.crypto.SecretKey;
import java.util.*;
import static at.favre.lib.bytes.BytesValidators.*;
import static at.favre.lib.idmask.IdMaskEngine.MAX_KEY_ID;

/**
 * Manages secret keys of {@link IdMask}. This either encapsulates a single
 * active key and optionally multiple legacy keys used to decrypt content
 * encrypted with it. Keys are identified with key ids. Depending on the
 * implementation, given key might not be used directly, but a derived version.
 */
public interface KeyManager {

    /**
     * Minimum byte length of allowed keys
     */
    int MIN_KEY_LENGTH_BYTE = 12;

    /**
     * Maximum byte length of allowed keys
     */
    int MAX_KEY_LENGTH_BYTE = 64;

    /**
     * Gets an id-key for given key id.
     *
     * @param id to find the key by
     * @return key or null if not found
     */
    IdSecretKey getById(int id);

    /**
     * Get current active key. This is the key used to encrypt new ids.
     *
     * @return active secret key
     */
    IdSecretKey getActiveKey();

    /**
     * Get the key id of currents active secret key.
     *
     * @return key id
     */
    int getActiveKeyId();

    /**
     * Size of currently managed keys including active key.
     *
     * @return size of managed keys
     */
    int size();

    /**
     * Clears each individual key (calls {@link IdSecretKey#clear()} on every key) and
     * removes all managed keys.
     */
    void clear();

    /**
     * Factory and main API for creating new key managers.
     */
    @SuppressWarnings("WeakerAccess")
    final class Factory {

        /**
         * If no explicit id is used, this is the used default key id
         */
        public static final int DEFAULT_KEY_ID = 0;

        private Factory() {
        }

        /**
         * Creates a new key manager with a single id key, which will be used as active key.
         * <p>
         * A key must be between 8 and 64 bytes, must not only contains zeros and must
         * have reasonable entropy (check with 'Bytes.wrap(key).entropy()').
         *
         * @param activeKey to use
         * @return manager
         */
        public static KeyManager with(IdSecretKey activeKey) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Creates a new key manager with a single key and id, which will be used as active key.
         *
         * @param id        for given key which must be between 0 and 15 (within 4 bit)
         * @param secretKey used to encrypt which must be between 8 and 64 bytes, must not
         *                  only contains zeros and must have reasonable entropy
         *                  (check with 'Bytes.wrap(key).entropy()').
         * @return manager
         */
        public static KeyManager with(int id, byte[] secretKey) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Creates a new key manager with a single key and default id, which will be used as active key.
         *
         * @param secretKey used to encrypt which must be between 8 and 64 bytes, must not
         *                  only contains zeros and must have reasonable entropy
         *                  (check with 'Bytes.wrap(key).entropy()').
         * @return manager
         */
        public static KeyManager with(byte[] secretKey) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Creates a new key manager with a single key and default id, which will be used as active key.
         *
         * @param secretAesKey used to encrypt which should be an AES key and should be either 16 or 32
         *                     byte must not only contains zeros and must have reasonable entropy
         *                     (check with 'Bytes.wrap(key).entropy()').
         * @return manager
         */
        public static KeyManager with(SecretKey secretAesKey) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Creates a new key manager with a single active key and multiple,
         * keys which are supported for decryption.
         *
         * @param activeKey  used to encrypt new data
         * @param legacyKeys to support decryption of older ids
         * @return manager
         */
        public static KeyManager withKeyAndLegacyKeys(IdSecretKey activeKey, IdSecretKey... legacyKeys) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * This is only for internal use. Creates a random 16 byte long key
         *
         * @return manager
         */
        static KeyManager withRandom() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Default implementation
     */
    final class Default implements KeyManager {

        private final Map<Integer, IdSecretKey> keys = new HashMap<>(3);

        private final int activeKeyId;

        Default(IdSecretKey activeKey, IdSecretKey... moreKeys) {
            activeKeyId = Objects.requireNonNull(activeKey, "activeKey").keyId;
            List<IdSecretKey> list = new ArrayList<>(1 + (moreKeys != null ? moreKeys.length : 0));
            list.add(activeKey);
            if (moreKeys != null) {
                list.addAll(Arrays.asList(moreKeys));
            }
            for (IdSecretKey idSecretKey : list) {
                if (keys.containsKey(idSecretKey.keyId)) {
                    throw new IllegalArgumentException("key with id " + idSecretKey.keyId + " already added");
                }
                keys.put(idSecretKey.keyId, Objects.requireNonNull(idSecretKey, "idSecretKey " + idSecretKey.keyId));
            }
        }

        @Override
        public IdSecretKey getById(int id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public IdSecretKey getActiveKey() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public int getActiveKeyId() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public int size() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public void clear() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Used as cached key derivation proxy.
     */
    final class CachedKdfConverter implements KeyManager {

        static KeyManager wrap(KeyManager keyManager, KdfConverter converter) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        private final Map<Integer, byte[]> cache;

        private final KeyManager keyManager;

        private final KdfConverter converter;

        CachedKdfConverter(KeyManager keyManager, KdfConverter converter) {
            this.keyManager = Objects.requireNonNull(keyManager, "keyManager");
            this.converter = Objects.requireNonNull(converter, "converter");
            this.cache = new HashMap<>(keyManager.size());
        }

        @Override
        public IdSecretKey getById(int id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public IdSecretKey getActiveKey() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public int getActiveKeyId() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public int size() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public void clear() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Simple interface for deriving keys used in {@link CachedKdfConverter}.
         */
        public interface KdfConverter {

            byte[] convert(IdSecretKey idSecretKey);
        }
    }

    /**
     * Model representing a secret key for encrypting ids and a key id for
     * later matching the id.
     */
    @SuppressWarnings("WeakerAccess")
    final class IdSecretKey {

        private final int keyId;

        private final byte[] keyBytes;

        /**
         * Create new instance.
         *
         * @param keyId    for given key which must be between 0 and 15 (within 4 bit)
         * @param keyBytes used to encrypt which must be between {@link #MIN_KEY_LENGTH_BYTE}
         *                 and {@link #MAX_KEY_LENGTH_BYTE} bytes, must not
         *                 only contains zeros and must have reasonable entropy
         *                 (check with 'Bytes.wrap(key).entropy()').
         */
        public IdSecretKey(int keyId, byte[] keyBytes) {
            Bytes bytes = Bytes.wrap(keyBytes);
            if (!bytes.validate(and(atLeast(MIN_KEY_LENGTH_BYTE), atMost(MAX_KEY_LENGTH_BYTE), notOnlyOf((byte) 0))) || bytes.entropy() < 2.5) {
                throw new IllegalArgumentException("key must be at least 8 byte, at most 64 byte and must not only contain zeros, also must have high entropy");
            }
            if (keyId < 0 || keyId > MAX_KEY_ID) {
                throw new IllegalArgumentException("key id must be between 0 and " + MAX_KEY_ID);
            }
            this.keyId = keyId;
            this.keyBytes = keyBytes;
        }

        /**
         * Id of the key
         *
         * @return id (0-15)
         */
        public int getKeyId() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Raw bytes of the key
         *
         * @return bytes
         */
        public byte[] getKeyBytes() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        /**
         * Clears key bytes (i.e. overwrites with random data)
         */
        public void clear() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public boolean equals(Object o) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public int hashCode() {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }
}
