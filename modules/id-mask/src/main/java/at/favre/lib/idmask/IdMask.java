package at.favre.lib.idmask;

import at.favre.lib.bytes.Bytes;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.UUID;

/**
 * Id mask is responsible for masking/encoding ids in a reversible way.
 * <p>
 * This is mainly used for database or other ids which are published to the public
 * and should be obfuscated as to make it harder to guess and understand related ids
 * (e.g in a sequence).
 * <p>
 * IdMask should be thread-safe.
 *
 * @param <T> type of the id
 */
public interface IdMask<T> {

    /**
     * Mask a given id.
     *
     * @param id to mask
     * @return encoded masked id
     * @throws IllegalArgumentException if basic parameter validation fails
     */
    String mask(T id);

    /**
     * Unmask id that was previously masked with {@link #mask(Object)}
     *
     * @param encoded to unmask
     * @return original id
     * @throws IdMaskSecurityException  if used secret key, authentication tag, or version identifiers are incorrect
     * @throws IllegalArgumentException if basic parameter validation fails
     */
    T unmask(String encoded);

    /**
     * Base implementation
     */
    abstract class BaseIdMask {

        private final IdMaskEngine engine;

        private final Config config;

        BaseIdMask(IdMaskEngine engine, Config config) {
            this.engine = engine;
            this.config = config;
        }

        String _encode(byte[] id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        byte[] _decode(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Implementation which handles long type ids (64 bit integers)
     */
    final class LongIdMask extends BaseIdMask implements IdMask<Long> {

        LongIdMask(Config config) {
            super(new IdMaskEngine.EightByteEncryptionEngine(config.keyManager(), config.securityProvider(), config.secureRandom(), config.encoding(), config.randomizedIds(), config.autoWipeMemory()), config);
        }

        @Override
        public String mask(Long id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public Long unmask(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Implementation which handles two long ids (2x 64 bit ids)
     */
    final class LongIdTupleMask extends BaseIdMask implements IdMask<LongTuple> {

        LongIdTupleMask(Config config) {
            super(new IdMaskEngine.SixteenByteEngine(config.keyManager(), config.highSecurityMode(), config.encoding(), config.secureRandom(), config.securityProvider(), config.randomizedIds(), config.autoWipeMemory()), config);
        }

        @Override
        public String mask(LongTuple id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public LongTuple unmask(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Implementation which handles uuids (Universally unique identifier).
     * <p>
     * You can use {@link UUID#fromString(String)} to parse a string representation
     * to the typed version.
     */
    final class UuidMask extends BaseIdMask implements IdMask<UUID> {

        UuidMask(Config config) {
            super(new IdMaskEngine.SixteenByteEngine(config.keyManager(), config.highSecurityMode(), config.encoding(), config.secureRandom(), config.securityProvider(), config.randomizedIds(), config.autoWipeMemory()), config);
        }

        @Override
        public String mask(UUID id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public UUID unmask(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Implementation which handles a generic 128 bit integer
     * (or other 16 byte long array)
     */
    final class ByteArray128bitMask extends BaseIdMask implements IdMask<byte[]> {

        ByteArray128bitMask(Config config) {
            super(new IdMaskEngine.SixteenByteEngine(config.keyManager(), config.highSecurityMode(), config.encoding(), config.secureRandom(), config.securityProvider(), config.randomizedIds(), config.autoWipeMemory()), config);
        }

        @Override
        public String mask(byte[] id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public byte[] unmask(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }

    /**
     * Implementation which handles a big integer up to 15 byte two complements representation
     */
    final class BigIntegerIdMask extends BaseIdMask implements IdMask<BigInteger> {

        private static final int SUPPORTED_LENGTH = 15;

        BigIntegerIdMask(Config config) {
            super(new IdMaskEngine.SixteenByteEngine(config.keyManager(), config.highSecurityMode(), config.encoding(), config.secureRandom(), config.securityProvider(), config.randomizedIds(), config.autoWipeMemory()), config);
        }

        @Override
        public String mask(BigInteger id) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }

        @Override
        public BigInteger unmask(String encoded) {
            throw new UnsupportedOperationException("STUB: not implemented");
        }
    }
}
