/*
 * Copyright The Athenz Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import React from 'react';
import { fireEvent, waitFor } from '@testing-library/react';
import GroupRow from '../../../components/group/GroupRow';
import { colors } from '../../../components/denali/styles';
import { renderWithRedux } from '../../../tests_utils/ComponentsTestUtils';

describe('GroupRow', () => {
    it('should render', () => {
        const details = {
            name: 'athens:group.testui',
            modified: '2017-08-03T18:44:41.867Z',
        };
        const domain = 'domain';
        const color = colors.row;
        const idx = '50';
        const timeZone = 'UTC';

        const { getByTestId } = renderWithRedux(
            <table>
                <tbody>
                    <GroupRow
                        details={details}
                        domain={domain}
                        color={color}
                        idx={idx}
                        timeZone={timeZone}
                    />
                </tbody>
            </table>
        );
        const roleRow = getByTestId('group-row');

        expect(roleRow).toMatchSnapshot();
    });

    const renderRow = (description) =>
        renderWithRedux(
            <table>
                <tbody>
                    <GroupRow
                        details={{
                            name: 'athens:group.testui',
                            modified: '2017-08-03T18:44:41.867Z',
                            description,
                        }}
                        domain='domain'
                        color={colors.row}
                        idx='50'
                        timeZone='UTC'
                    />
                </tbody>
            </table>
        );

    it('should render description icon when group has a description', () => {
        const { getByTestId } = renderRow('group for testing');
        expect(getByTestId('description-icon')).toBeInTheDocument();
    });

    it('should not render description icon without a description', () => {
        const { queryByTestId } = renderRow(undefined);
        expect(queryByTestId('description-icon')).toBeNull();
    });

    it('should confirm the copy only after the clipboard write succeeds', async () => {
        const writeText = jest.fn().mockResolvedValue();
        Object.assign(navigator, { clipboard: { writeText } });
        const { getByTestId, getByText } = renderRow('group for testing');
        fireEvent.mouseEnter(getByTestId('description-icon'));
        fireEvent.mouseOver(getByTestId('description-icon'));
        fireEvent.click(getByTestId('description-icon'));
        await waitFor(() =>
            expect(writeText).toHaveBeenCalledWith('group for testing')
        );
        await waitFor(() =>
            expect(getByText('Copied to clipboard')).toBeInTheDocument()
        );
    });

    it('should not confirm the copy when the clipboard write fails', async () => {
        const writeText = jest.fn().mockRejectedValue(new Error('denied'));
        Object.assign(navigator, { clipboard: { writeText } });
        const { getByTestId, queryByText } = renderRow('group for testing');
        fireEvent.mouseEnter(getByTestId('description-icon'));
        fireEvent.mouseOver(getByTestId('description-icon'));
        fireEvent.click(getByTestId('description-icon'));
        await waitFor(() => expect(writeText).toHaveBeenCalled());
        expect(queryByText('group for testing')).not.toBeNull();
        expect(queryByText('Copied to clipboard')).toBeNull();
    });
});
