import contextlib,io,unittest
from unittest import mock
from bughunt import cli

class LoginCliBootstrapTests(unittest.TestCase):
    def test_broker_only_login_command_needs_no_direct_database_bootstrap(self):
        with mock.patch.object(cli.db,'ensure_indexes',side_effect=AssertionError('direct database access')), \
             mock.patch.object(cli.tooling,'ensure_indexes',side_effect=AssertionError('tool database access')), \
             mock.patch.object(cli.auth,'broker_call',return_value={'attempt_id':'fixture-attempt'}) as broker, \
             contextlib.redirect_stdout(io.StringIO()):
            cli.main(['login','show','fixture-attempt'])
        broker.assert_called_once_with('/v1/login/attempts/fixture-attempt',timeout=15)

    def test_unrelated_commands_keep_their_existing_database_bootstrap(self):
        parser=mock.Mock();args=mock.Mock();args.func=mock.Mock();parser.parse_args.return_value=args
        with mock.patch.object(cli,'build_parser',return_value=parser), \
             mock.patch.object(cli.db,'ensure_indexes') as database, \
             mock.patch.object(cli.tooling,'ensure_indexes') as tools:
            cli.main([])
        database.assert_called_once();tools.assert_called_once();args.func.assert_called_once_with(args)

if __name__=='__main__':unittest.main()
