package com.example;

public class Buggy {
    public static int divideZero() { int d = 0; return 123 / d; }
    public static int divideLiteral(int x) { return x / 0; }
    public static int negativeArray() { return new int[-3].length; }
    public static int oob() { int[] a = new int[2]; return a[5]; }
    public static int fine(int x, int n) { int[] a = new int[n]; return x != 0 ? x + 1 : a.length; }
}
