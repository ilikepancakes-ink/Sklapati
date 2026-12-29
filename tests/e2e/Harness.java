import com.example.Calc;
import com.example.Buggy;
import java.util.Random;

public class Harness {
    interface Body { Object run(); }
    static void check(StringBuilder sb, String tag, Body b) {
        try { sb.append(tag).append('=').append(b.run()).append('\n'); }
        catch (Throwable t) { sb.append(tag).append("!").append(t.getClass().getName()).append('\n'); }
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        Random r = new Random(0x5eedc0deL);
        for (int i = -300; i <= 300; i++) {
            final int x = i;
            for (int b = -3; b <= 3; b++) {
                final int bb = b;
                check(sb, "arith", () -> Calc.arithmetic(x, bb));
                check(sb, "wide", () -> Calc.wide(((long) x << 32) ^ (x * 31L), bb));
            }
            check(sb, "sparse", () -> Calc.sparse(x * 997));
        }
        for (int i = 0; i < 40000; i++) {
            final int a = r.nextInt();
            final int b = r.nextInt();
            final long l = r.nextLong();
            check(sb, "ar", () -> Calc.arithmetic(a, b));
            check(sb, "wd", () -> Calc.wide(l, b));
            check(sb, "fl", () -> Double.doubleToRawLongBits(Calc.floats(l * 1e-300, Float.intBitsToFloat(b))));
            check(sb, "gr", () -> Calc.guarded(Math.floorMod(a, 4)));
        }
        double[] vals = {0.0, -0.0, 1.0, -3.5, Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY, Double.MIN_VALUE, Double.MAX_VALUE};
        for (double a : vals) {
            for (float b : new float[]{0f, -0f, 1.25f, Float.NaN, Float.NEGATIVE_INFINITY}) {
                check(sb, "fv", () -> Double.doubleToRawLongBits(Calc.floats(a, b)));
            }
        }
        for (int n = -2; n <= 4; n++) { final int nn = n; check(sb, "lbl", () -> Calc.label(nn)); }
        for (boolean f : new boolean[]{false, true}) check(sb, "nr", () -> Calc.neverReachedPath(f));
        for (int i = -20; i < 40; i++) { final int ii = i; check(sb, "af", () -> Calc.arrayFill(ii)); }
        check(sb, "fn", () -> Buggy.fine(3, 4));
        System.out.print(sb);
    }
}
