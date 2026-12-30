package io.quarkusdroneshop.yata.domain.schedule;

import java.time.DayOfWeek;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;

/**
 * 定期実行の時刻。毎日か毎週。予定の時刻から1時間以内だけ実行し、過ぎたら見送る。
 *
 * @param weekday 毎週の場合の曜日。毎日なら null
 */
public record Cycle(DayOfWeek weekday, LocalTime time) {

    public enum State { WAIT, DUE, MISSED }

    /** @param lastDate この予定を最後に扱った日。まだなら null */
    public State state(LocalDateTime now, LocalDate lastDate) {
        LocalDateTime planned = now.toLocalDate().atTime(time);
        if (planned.isAfter(now)) {
            planned = planned.minusDays(1);
        }
        if (weekday != null && planned.getDayOfWeek() != weekday
                || lastDate != null && !lastDate.isBefore(planned.toLocalDate())) {
            return State.WAIT;
        }
        return planned.plusHours(1).isAfter(now) ? State.DUE : State.MISSED;
    }
}
