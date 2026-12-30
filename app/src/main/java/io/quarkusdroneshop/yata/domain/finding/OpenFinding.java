package io.quarkusdroneshop.yata.domain.finding;

import io.quarkusdroneshop.yata.model.Finding;
import java.util.List;

/** まだ解消を確かめていない指摘。scope は、最後に見つけたときに調べた場所。 */
public record OpenFinding(String engine, Finding finding, List<String> scope) {}
