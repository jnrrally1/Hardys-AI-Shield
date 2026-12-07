"""Versioned fictional login baselines for offline detector demonstrations."""

FICTIONAL_LOGIN_BASELINES_V1 = {
    "version": 1,
    "accounts": {
        "fictional_user_01": {
            "permitted_utc_hour_ranges": [{"start_hour": 8, "end_hour": 18}],
            "permitted_simulated_source_ids": ["sim_src_01"],
        },
        "fictional_user_02": {
            "permitted_utc_hour_ranges": [{"start_hour": 7, "end_hour": 22}],
            "permitted_simulated_source_ids": ["sim_src_01", "sim_src_02"],
        },
        "fictional_user_03": {
            "permitted_utc_hour_ranges": [{"start_hour": 22, "end_hour": 6}],
            "permitted_simulated_source_ids": ["sim_src_02"],
        },
        "fictional_user_04": {
            "permitted_utc_hour_ranges": [{"start_hour": 0, "end_hour": 24}],
            "permitted_simulated_source_ids": ["sim_src_02", "sim_src_03"],
        },
        "fictional_user_05": {
            "permitted_utc_hour_ranges": [{"start_hour": 9, "end_hour": 17}],
            "permitted_simulated_source_ids": ["sim_src_03"],
        },
    },
}
