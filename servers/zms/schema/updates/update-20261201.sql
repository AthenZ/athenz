ALTER TABLE `zms_server`.`assertion` ADD INDEX `idx_role_action_policy` (`role` ASC, `action` ASC, `policy_id` ASC);
