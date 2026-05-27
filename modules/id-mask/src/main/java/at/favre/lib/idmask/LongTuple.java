package at.favre.lib.idmask;

import java.util.Objects;

/**
 * Simple tuple encapsulating 2 longs (64 bit integers).
 * Can be used to easily mask 2 ids to one masked id.
 */
@SuppressWarnings("WeakerAccess")
public final class LongTuple {

    private final long num1;

    private final long num2;

    /**
     * Create new instance with given long numbers
     *
     * @param num1 first 64 bit integer
     * @param num2 second 64 bit integer
     */
    public LongTuple(long num1, long num2) {
        this.num1 = num1;
        this.num2 = num2;
    }

    public long getNum1() {
        throw new UnsupportedOperationException("STUB: not implemented");
    }

    public long getNum2() {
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
