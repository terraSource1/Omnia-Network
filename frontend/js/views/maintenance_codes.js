// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Session 20a-man: the fixed maintenance codes, mirror of backend/src/maintenance/codes.rs.
(function () {
    'use strict';
    Omnia.maintenanceCodes = Object.freeze({
        categories: Object.freeze(['computer', 'server', 'laptop', 'printer', 'network', 'mobile', 'camera', 'iot', 'medical', 'ot', 'other']),
        checkStates: Object.freeze(['ok', 'check_recommended', 'out_of_service']),
        planKinds: Object.freeze(['preventive', 'inspection', 'cleaning', 'calibration', 'safety', 'replacement']),
        dueStates: Object.freeze(['overdue', 'due_soon', 'scheduled']),
    });
})();
