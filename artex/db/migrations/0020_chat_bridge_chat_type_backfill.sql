-- Chat bridge (issue #5): backfill chat_type for chats saved before 0019.
--
-- 0019 added chat_bridge_chats.chat_type with DEFAULT '', and approval pushes
-- go to a chat only when chat_type='private' or groups can act. A private chat
-- that selected its task before 0019 therefore got no pushes until it ran
-- /task again.
--
-- Telegram gives a private chat the user's own id, a positive number, and
-- every shared chat (group, supergroup, channel) a negative one. Only rows
-- still empty are touched; any other kind keeps '' and counts as shared, as
-- before. The next /task records the transport's exact type.
UPDATE chat_bridge_chats SET chat_type='private'
WHERE kind='telegram' AND chat_type='' AND chat_id ~ '^[1-9][0-9]*$';

UPDATE chat_bridge_chats SET chat_type='group'
WHERE kind='telegram' AND chat_type='' AND chat_id ~ '^-[1-9][0-9]*$';
