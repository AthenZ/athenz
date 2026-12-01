ALTER TABLE `zms_server`.`assertion` ADD INDEX `idx_policy_role_action` (`policy_id` ASC, `role` ASC, `action` ASC);
ALTER TABLE `zms_server`.`role` ADD INDEX `idx_trust` (`trust` ASC);
