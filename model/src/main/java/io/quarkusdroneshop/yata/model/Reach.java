package io.quarkusdroneshop.yata.model;

/**
 * 1つの役割が1つの資源に届くか。期待と実際を並べる。
 *
 * @param mayRead 読んでよいか。null は未定
 * @param read    実際に読めたか。null は試せていない
 */
public record Reach(String resource, boolean pii, String role, Boolean mayRead, Boolean mayWrite, Boolean read,
                    Boolean write) {}
