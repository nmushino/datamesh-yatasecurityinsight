package io.quarkusdroneshop.yata.domain.access;

import java.util.Set;

/** 誰が何をできるか (docs/design.md の8章)。管理者はすべてのサイト、ほかは担当サイトだけ。 */
public record Access(String user, boolean admin, boolean operator, Set<String> sites) {

    public boolean sees(String site) {
        return admin || sites.contains(site);
    }

    /** 診断の実行、担当の記録、登録と除外の申請。 */
    public boolean operates(String site) {
        return admin || operator && sites.contains(site);
    }
}
