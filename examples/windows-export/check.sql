SELECT COUNT(*) AS differences
FROM (
    SELECT batch, line_no, units
    FROM (
        SELECT batch, line_no, units,  1 AS delta FROM expected
        UNION ALL
        SELECT batch, line_no, units, -1 AS delta FROM received
    )
    GROUP BY batch, line_no, units
    HAVING SUM(delta) <> 0
)
