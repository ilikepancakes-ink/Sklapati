package com.example;

public class Calc {
    public static int arithmetic(int a, int b) {
        int x = 7;
        int y = x * 3 + 5;
        int z = (a ^ b) + (x << 2) + y;
        if (z > 100) { z -= 17; } else { z += 23; }
        for (int i = 0; i < 5; i++) { z += (a + i) ^ (b - i); }
        switch (a) {
            case 0: return z + 1;
            case 1: return z + 2;
            case 2: return z + 3;
            case 3: return z + 4;
            case 4: return z + 5;
            default: return -z;
        }
    }

    public static int sparse(int x) {
        switch (x) {
            case -100: return 7;
            case 50: return 8;
            case 9000: return 9;
            default: return 10;
        }
    }

    public static long wide(long a, int b) {
        long r = a * 31L + b;
        return (b & 7) == 0 ? r : (r >>> 3) ^ (a >> 2);
    }

    public static double floats(double a, float b) { return a / 3.0 + (double) (b * 2.5f); }

    public static int guarded(int a) {
        int[] arr = {1, 2, 3, 4};
        try {
            if (a == 99) throw new IllegalArgumentException("bad");
            return arr[a] + a * 2;
        } catch (ArrayIndexOutOfBoundsException e) {
            return -10;
        } catch (IllegalArgumentException e) {
            return -20;
        } finally {
            arr[0] = 99;
        }
    }

    public static String label(int n) {
        String s = n == 1 ? "one" : n == 2 ? "two" : "many";
        switch (s) {
            case "one": return "1";
            case "two": return "2";
            default: return s + n;
        }
    }

    public static int neverReachedPath(boolean flag) {
        int r = 0;
        if (!flag) { return r + 1; }
        r += 4;
        if (r > 1000) { return r; }
        return r;
    }

    public static int arrayFill(int i) {
        int[] a = {17, 29, 43, 71, 89, 107, 131, 157, 181, 199, 223, 251};
        return a[i & 15];
    }
}
